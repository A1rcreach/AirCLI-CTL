package sqlite

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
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
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := tables(t, s); !slices.Equal(got, Tables) {
		t.Fatalf("tables\n got %v\nwant %v", got, Tables)
	}
	for _, daemonOnly := range []string{"operations", "owned", "exec_log", "events", "fs_items", "fs_scans", "drift_state", "users", "groups", "policy_permissions"} {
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
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var v string
	if err := s.db.QueryRow(`SELECT value FROM meta WHERE key='probe'`).Scan(&v); err != nil || v != "1" {
		t.Fatalf("reopen lost the data: %q %v", v, err)
	}
	// foreign keys are on: an assignment needs its account and role
	if _, err := s.db.Exec(`INSERT INTO policy_assignments(account,role,assigned_by,assigned_at) VALUES('nobody','none','t',1)`); err == nil {
		t.Error("an assignment without account and role was stored")
	}
}

// The database refuses a directory or file others can read.
func TestCTLDatabasePrivate(t *testing.T) {
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(open, "ctl.db")); err == nil {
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
	if _, err := Open(path); err == nil {
		t.Error("a 0644 database file was accepted")
	}
}
