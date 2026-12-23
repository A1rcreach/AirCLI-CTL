// Package ctlstore opens fresh CTL databases (ctl.db) for tests.
package ctlstore

import (
	"os"
	"path/filepath"
	"testing"

	ctlsqlite "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
)

// New opens a fresh ctl.db in a private directory, closed at cleanup,
// its rows sealed under the master key keyID names.
func New(t testing.TB, keyID string) *ctlsqlite.DB {
	t.Helper()
	db, _ := NewPath(t, keyID)
	return db
}

// NewPath is New that also reports the database's path.
func NewPath(t testing.TB, keyID string) (*ctlsqlite.DB, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "airctl")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "ctl.db")
	memberRules := authz.MemberTemplate()
	db, err := ctlsqlite.Open(p, keyID, ctlsqlite.Seed{MemberRules: memberRules, MemberDigest: authz.RuleDigest(memberRules)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, p
}
