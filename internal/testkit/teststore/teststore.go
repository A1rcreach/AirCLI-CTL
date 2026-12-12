// Package teststore opens a real SQLite store in a test's temp directory,
// seeded like a fresh install (the operator role).
package teststore

import (
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/install"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakes"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sqlite"
)

// Seed is the seed a fresh install uses: the operator role.
func Seed() sqlite.Seed {
	return sqlite.Seed{Role: install.OperatorRole, Ops: install.OperatorOps, Now: fakes.Start.Unix()}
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
