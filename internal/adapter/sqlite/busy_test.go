package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sqliteopen"
)

// A writer that finds the database locked waits and retries BEGIN; it
// succeeds once the other writer commits.
func TestWriteRetriesWhileBusy(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.db")
	db, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	other, err := sql.Open("sqlite", "file:"+p+"?_pragma=busy_timeout(0)&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	// busy_timeout(0): the raw handle sees SQLITE_BUSY at once, which busy() classifies
	hold, err := db.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.BeginTx(context.Background(), nil); !sqliteopen.IsBusy(err) {
		t.Fatalf("want SQLITE_BUSY, got %v", err)
	}
	go func() { time.Sleep(100 * time.Millisecond); _ = hold.Commit() }()
	if err := db.Write(context.Background(), func(port.Tx) error { return nil }); err != nil {
		t.Fatalf("write after the lock was released: %v", err)
	}
}
