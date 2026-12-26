package sqlite

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func TestClosedStoreErrorIsTyped(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := Open(filepath.Join(dir, "ctl.db"), "mk-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	err = db.Read(context.Background(), func(port.Tx) error { return nil })
	if !errors.Is(err, port.ErrStoreClosed) {
		t.Fatalf("read after close = %v, want ErrStoreClosed", err)
	}
	err = db.Write(context.Background(), func(port.Tx) error { return nil })
	if !errors.Is(err, port.ErrStoreClosed) {
		t.Fatalf("write after close = %v, want ErrStoreClosed", err)
	}
}
