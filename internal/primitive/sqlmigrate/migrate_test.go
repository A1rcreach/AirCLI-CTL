package sqlmigrate

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func openMem(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:mem-"+t.Name()+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestRequireMatches(t *testing.T) {
	db := openMem(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := Stamp(tx, 3); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := Require(context.Background(), db, 3, "", ""); err != nil {
		t.Fatal(err)
	}
}

func TestRequireRefusesOlder(t *testing.T) {
	db := openMem(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := Stamp(tx, 1); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	err = Require(context.Background(), db, 3, t.TempDir(), "db")
	if err == nil || !errors.Is(err, fault.Conflict) {
		t.Fatalf("got %v", err)
	}
}

func TestRequireRefusesNewer(t *testing.T) {
	db := openMem(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := Stamp(tx, 9); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	err = Require(context.Background(), db, 3, "", "")
	if err == nil || !errors.Is(err, fault.Conflict) {
		t.Fatalf("got %v", err)
	}
}

func TestRequireRefusesUnstamped(t *testing.T) {
	db := openMem(t)
	if _, err := db.Exec(`CREATE TABLE t(x)`); err != nil {
		t.Fatal(err)
	}
	err := Require(context.Background(), db, 1, filepath.Join(t.TempDir(), "upgrades"), "x.db")
	if err == nil || !errors.Is(err, fault.Conflict) {
		t.Fatalf("got %v", err)
	}
}
