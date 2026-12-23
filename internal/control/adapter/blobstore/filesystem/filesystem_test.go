package filesystem

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

func TestFilesystemStoreAtomicAndSymlinkRejection(t *testing.T) {
	root := t.TempDir()
	st, err := Open(dbackup.FilesystemConfig{Path: root}, ids.Random{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Probe verifies CreateOnly.
	rep, err := st.Probe(ctx)
	if err != nil || !rep.Reachable || !rep.ConditionalCreateSupported {
		t.Fatalf("probe = (%+v, %v)", rep, err)
	}

	// PutStream CreateOnly succeeds once, fails with ErrBlobPrecondition second time.
	key := "inst1/pol1/snapshots/s1.acbk"
	meta, err := st.PutStream(ctx, key, bytes.NewReader([]byte("hello-acbk")), port.PutOptions{CreateOnly: true})
	if err != nil || meta.Size != 10 {
		t.Fatalf("put1 = (%+v, %v)", meta, err)
	}
	if _, err := st.PutStream(ctx, key, bytes.NewReader([]byte("overwrite")), port.PutOptions{CreateOnly: true}); !errors.Is(err, port.ErrBlobPrecondition) {
		t.Fatalf("expected ErrBlobPrecondition, got %v", err)
	}

	// GetStream returns original content.
	rc, _, err := st.GetStream(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "hello-acbk" {
		t.Fatalf("got %q, want hello-acbk", got)
	}

	// Path traversal must be rejected.
	if _, err := st.PutStream(ctx, "../escape.acbk", bytes.NewReader([]byte("x")), port.PutOptions{}); err == nil {
		t.Fatal("expected traversal rejection")
	}

	// Symlink escape must be rejected.
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutStream(ctx, "linkdir/evil.acbk", bytes.NewReader([]byte("x")), port.PutOptions{}); err == nil {
		t.Fatal("expected symlink directory rejection")
	}

	_ = os.Remove(filepath.Join(root, "linkdir"))

	// List finds key.
	var found int
	for m, err := range st.List(ctx, "inst1/") {
		if err != nil {
			t.Fatal(err)
		}
		if m.Key == key {
			found++
		}
	}
	if found != 1 {
		t.Fatalf("expected 1 listed key, got %d", found)
	}

	// Delete removes key.
	if err := st.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.Head(ctx, key); err != nil || ok {
		t.Fatalf("expected deleted, got ok=%v err=%v", ok, err)
	}
}
