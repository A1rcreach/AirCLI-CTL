// Package teststore opens a real daemon SQLite store (airctl.db) in a
// test's temp directory, as a fresh install creates it.
package teststore

import (
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sqlite"
)

// Open opens a store at path (created if absent).
func Open(t testing.TB, path string) *sqlite.DB {
	t.Helper()
	db, err := sqlite.Open(path)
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
