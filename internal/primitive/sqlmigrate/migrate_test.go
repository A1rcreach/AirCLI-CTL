package sqlmigrate

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	_ "modernc.org/sqlite"
)

func openTestDB(t *testing.T, p string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+p+"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestApplyMultiUpgradeSnapshotsAndRejectDowngrade(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	snapDir := filepath.Join(dir, "upgrades")
	db := openTestDB(t, dbPath)

	if _, err := db.Exec(`CREATE TABLE items(id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	migsTwo := []Migration{
		{Version: 1, Name: "baseline", SQL: ""},
		{Version: 2, Name: "add-note", SQL: `ALTER TABLE items ADD COLUMN note TEXT NOT NULL DEFAULT ''`},
	}
	if err := Apply(ctx, db, 2, migsTwo, snapDir, "test.db"); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	entries, err := os.ReadDir(snapDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 snapshot after first upgrade, got %d (%v)", len(entries), err)
	}
	if !strings.HasPrefix(entries[0].Name(), "test.db.from-0-to-2.") {
		t.Fatalf("unexpected snapshot name %q", entries[0].Name())
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(filepath.Join(snapDir, entries[0].Name()))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("snapshot perms = %v (%v), want 0600", st.Mode().Perm(), err)
		}
	}

	// Second sequential upgrade must succeed without colliding with the previous snapshot.
	migsThree := append(migsTwo, Migration{
		Version: 3,
		Name:    "add-tag",
		SQL:     `ALTER TABLE items ADD COLUMN tag TEXT NOT NULL DEFAULT ''`,
	})
	if err := Apply(ctx, db, 3, migsThree, snapDir, "test.db"); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	entries, err = os.ReadDir(snapDir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 snapshots after second upgrade, got %d (%v)", len(entries), err)
	}
	var uv int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&uv); err != nil || uv != 3 {
		t.Fatalf("user_version = %d (%v), want 3", uv, err)
	}
	if _, err := db.Exec(`INSERT INTO items(id, note, tag) VALUES(1, 'ok', 't')`); err != nil {
		t.Fatalf("migrated columns missing: %v", err)
	}

	// Downgrade must fail with fault.Conflict.
	err = Apply(ctx, db, 2, migsTwo, snapDir, "test.db")
	if err == nil || !errors.Is(err, fault.Conflict) {
		t.Fatalf("downgrade error = %v, want fault.Conflict", err)
	}
}

func TestApplyRejectsInvalidMigrationSequence(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t, filepath.Join(t.TempDir(), "seq.db"))
	cases := [][]Migration{
		{{Version: 2, Name: "a"}, {Version: 2, Name: "dup"}},
		{{Version: 2, Name: "a"}, {Version: 1, Name: "unsorted"}},
		{{Version: 1, Name: "only-one"}},
	}
	for i, migs := range cases {
		if err := Apply(ctx, db, 2, migs, "", ""); err == nil {
			t.Fatalf("case %d: expected validation error, got nil", i)
		}
	}
}
