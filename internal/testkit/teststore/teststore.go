// Package teststore opens a real daemon SQLite store (airctl.db) in a
// test's temp directory, as a fresh install creates it.
package teststore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sqlite"
)

var (
	tplOnce  sync.Once
	tplBytes []byte
	tplErr   error
)

func templateDB() ([]byte, error) {
	tplOnce.Do(func() {
		dir, err := os.MkdirTemp("", "airctl-teststore-tpl-*")
		if err != nil {
			tplErr = err
			return
		}
		defer os.RemoveAll(dir)
		src := filepath.Join(dir, "airctl.db")
		db, err := sqlite.Open(src)
		if err != nil {
			tplErr = err
			return
		}
		snap := filepath.Join(dir, "snap.db")
		err = db.Snapshot(snap)
		closeErr := db.Close()
		if err != nil {
			tplErr = err
			return
		}
		if closeErr != nil {
			tplErr = closeErr
			return
		}
		tplBytes, tplErr = os.ReadFile(snap)
	})
	return tplBytes, tplErr
}

// Open opens a store at path (created if absent).
func Open(t testing.TB, path string) *sqlite.DB {
	t.Helper()
	if path != "" && path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			raw, err := templateDB()
			if err != nil {
				t.Fatalf("teststore template: %v", err)
			}
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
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
