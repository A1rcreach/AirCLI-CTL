// Package teststore opens a real SQLite store in a test's temp directory,
// seeded like a fresh install (admin group sudo, ops group grant).
package teststore

import (
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/install"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakes"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sqlite"
)

// OpsOps are the service operations the seeded ops group grant covers.
var OpsOps = install.OpsGrant

// Seed is the seed a fresh install uses, with ops group "ops".
func Seed() sqlite.Seed {
	return sqlite.Seed{AdminGroups: []string{"sudo"}, OpsGroup: "ops", OpsOps: OpsOps, Now: fakes.Start.Unix()}
}

// Open opens a store at path (created and seeded if absent).
func Open(t testing.TB, path string) *sqlite.DB {
	t.Helper()
	db, err := sqlite.Open(path, Seed())
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// New opens a fresh store in a temp directory, closed at cleanup.
func New(t testing.TB) *sqlite.DB {
	t.Helper()
	db := Open(t, filepath.Join(t.TempDir(), "airctl.db"))
	t.Cleanup(func() { db.Close() })
	return db
}
