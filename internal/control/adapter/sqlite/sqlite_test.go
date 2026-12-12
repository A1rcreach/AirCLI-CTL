package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func tables(t *testing.T, s *DB) []string {
	t.Helper()
	rows, err := s.db.Query(`SELECT name FROM sqlite_master WHERE type='table' ORDER BY rowid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

// A fresh database has exactly the CTL tables; reopening it keeps the data
// (the schema is created once, never rebuilt).
func TestCTLSchemaFresh(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "airctl")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ctl.db")
	s, err := Open(path, "k1")
	if err != nil {
		t.Fatal(err)
	}
	if got := tables(t, s); !slices.Equal(got, Tables) {
		t.Fatalf("tables\n got %v\nwant %v", got, Tables)
	}
	for _, daemonOnly := range []string{"operations", "owned", "exec_log", "events", "fs_items", "fs_scans", "drift_state", "users", "groups"} {
		if slices.Contains(Tables, daemonOnly) {
			t.Errorf("the CTL database has %s", daemonOnly)
		}
	}
	if _, err := s.db.Exec(`INSERT INTO meta(key,value) VALUES('probe','1')`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("database file mode %v %v, want 0600", st.Mode(), err)
	}
	s, err = Open(path, "k1")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var v string
	if err := s.db.QueryRow(`SELECT value FROM meta WHERE key='probe'`).Scan(&v); err != nil || v != "1" {
		t.Fatalf("reopen lost the data: %q %v", v, err)
	}
	// foreign keys are on: a permission needs its role
	if _, err := s.db.Exec(`INSERT INTO policy_permissions(role,ops,selector,note,created_by,created_at) VALUES('none','[]','{}','',  't',1)`); err == nil {
		t.Error("a permission without its role was stored")
	}
}

// The schema's transaction records the master key ID; a reopened
// database keeps the recorded one; no ID creates no database.
func TestCTLSchemaRecordsKeyID(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "airctl")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(dir, "none.db"), ""); err == nil {
		t.Error("a schema without a master key ID was created")
	}
	path := filepath.Join(dir, "ctl.db")
	id := func(key string) string {
		s, err := Open(path, key)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		var v string
		if err := s.Read(context.Background(), func(tx port.Tx) (err error) { v, err = tx.MasterKeyID(); return }); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if got := id("k1"); got != "k1" {
		t.Fatalf("fresh database records %q", got)
	}
	if got := id("k2"); got != "k1" {
		t.Fatalf("reopened database records %q, want k1", got)
	}
}

// The database refuses a directory or file others can read.
func TestCTLDatabasePrivate(t *testing.T) {
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(open, "ctl.db"), "k1"); err == nil {
		t.Error("a 0755 directory was accepted")
	}
	dir := filepath.Join(t.TempDir(), "airctl")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ctl.db")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, "k1"); err == nil {
		t.Error("a 0644 database file was accepted")
	}
}
