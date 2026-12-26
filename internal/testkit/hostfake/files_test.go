package hostfake

import (
	"errors"
	"syscall"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
)

func TestFilesRenameSemantics(t *testing.T) {
	t.Parallel()
	fs := NewFiles("/a", "/b")
	if err := fs.WriteFile("/a/f1", []byte("1"), 0o600, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := fs.EnsureDir("/a/d1", 0o700, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := fs.EnsureDir("/a/d2", 0o700, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteFile("/a/d2/child", []byte("c"), 0o600, 0, 0); err != nil {
		t.Fatal(err)
	}

	// 1. Cross-parent rename rejected.
	err := fs.Rename("/a/f1", "/b/f1")
	var unsafeErr *fsx.UnsafeError
	if !errors.Is(err, fault.SafetyCheck) || !errors.As(err, &unsafeErr) {
		t.Fatalf("cross-parent rename err = %v, want *fsx.UnsafeError matching fault.SafetyCheck like internal/host/files", err)
	}
	// 2. Dir over file rejected with ENOTDIR.
	if err := fs.Rename("/a/d1", "/a/f1"); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("dir over file err = %v, want ENOTDIR", err)
	}
	// 3. File over dir rejected with EISDIR.
	if err := fs.Rename("/a/f1", "/a/d1"); !errors.Is(err, syscall.EISDIR) {
		t.Fatalf("file over dir err = %v, want EISDIR", err)
	}
	// 4. Dir over non-empty dir rejected with ENOTEMPTY.
	if err := fs.Rename("/a/d1", "/a/d2"); !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatalf("dir over non-empty dir err = %v, want ENOTEMPTY", err)
	}
	// 5. Dir over empty dir succeeds.
	if err := fs.EnsureDir("/a/empty", 0o700, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := fs.Rename("/a/d2", "/a/empty"); err != nil {
		t.Fatalf("dir over empty dir failed: %v", err)
	}
	if ok, _ := fs.Exists("/a/empty/child"); !ok {
		t.Fatal("expected descendant moved into /a/empty/child")
	}
}
