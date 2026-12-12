// Package ctlstore opens fresh CTL databases (ctl.db) for tests.
package ctlstore

import (
	"os"
	"path/filepath"
	"testing"

	ctlsqlite "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
)

// New opens a fresh ctl.db in a private directory, closed at cleanup.
func New(t testing.TB) *ctlsqlite.DB {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "airctl")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := ctlsqlite.Open(filepath.Join(dir, "ctl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}
