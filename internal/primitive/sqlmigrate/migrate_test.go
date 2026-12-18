package sqlmigrate

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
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

func TestApplyForwardAndRejectDowngrade(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	db := openTestDB(t, dbPath)

	if _, err := db.Exec(`CREATE TABLE items(id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(dir, "backups", "pre-upgrade.db")
	migs := []Migration{
		{Version: 1, Name: "baseline", SQL: ""},
		{Version: 2, Name: "add-note", SQL: `ALTER TABLE items ADD COLUMN note TEXT NOT NULL DEFAULT ''`},
	}
	if err := Apply(ctx, db, 2, migs, snap); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := os.Stat(snap); err != nil {
		t.Fatalf("expected pre-migration snapshot %s: %v", snap, err)
	}
	var uv int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&uv); err != nil || uv != 2 {
		t.Fatalf("user_version = %d (%v), want 2", uv, err)
	}
	if _, err := db.Exec(`INSERT INTO items(id, note) VALUES(1, 'ok')`); err != nil {
		t.Fatalf("migrated column missing: %v", err)
	}

	err := Apply(ctx, db, 1, migs, "")
	if err == nil || !errors.Is(err, fault.Conflict) {
		t.Fatalf("downgrade error = %v, want fault.Conflict", err)
	}
}
