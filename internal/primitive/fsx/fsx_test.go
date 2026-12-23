package fsx

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func TestNoSymlinkIsEverFollowed(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDir(base)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, _, err := d.EnsureDir("link", 0o755, -1, -1); err == nil {
		t.Fatal("EnsureDir accepted a symlink (M1)")
	}
	if err := WriteFileAt(filepath.Join(base, "link", "f"), []byte("x"), 0o600, -1, -1); err == nil {
		t.Fatal("wrote through symlinked parent")
	}
	os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600)
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(base, "f"))
	if _, _, err := d.ReadFile("f", 10); err == nil {
		t.Fatal("read through final symlink")
	}
	if _, err := OpenDir(filepath.Join(base, "link")); err == nil {
		t.Fatal("OpenDir followed symlink")
	}
}

func TestHardlinkAndSizeRefused(t *testing.T) {
	base := t.TempDir()
	os.WriteFile(filepath.Join(base, "a"), []byte("hello"), 0o600)
	os.Link(filepath.Join(base, "a"), filepath.Join(base, "b"))
	if _, _, err := ReadFileAt(filepath.Join(base, "a"), 100); err == nil {
		t.Fatal("hard-linked file accepted")
	}
	os.WriteFile(filepath.Join(base, "c"), make([]byte, 100), 0o600)
	if _, _, err := ReadFileAt(filepath.Join(base, "c"), 10); err == nil {
		t.Fatal("oversized file accepted")
	}
}

func TestAtomicWriteAndExcl(t *testing.T) {
	base := t.TempDir()
	p := filepath.Join(base, "f")
	if err := WriteFileAt(p, []byte("one"), 0o640, -1, -1); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAt(p, []byte("two"), 0o600, -1, -1); err != nil {
		t.Fatal(err)
	}
	b, st, err := ReadFileAt(p, 10)
	if err != nil || string(b) != "two" || st.Mode&0o777 != 0o600 {
		t.Fatalf("%q %o %v", b, st.Mode, err)
	}
	d, _ := OpenDir(base)
	defer d.Close()
	if err := d.CreateExcl("f", []byte("x"), 0o600, -1, -1); err == nil {
		t.Fatal("CreateExcl overwrote")
	}
	if err := d.RemoveTree("nope"); err != nil {
		t.Fatal(err)
	}
}

func TestSealedChain(t *testing.T) {
	if err := AssertSealedChain("/usr/bin"); err != nil {
		t.Fatalf("/usr/bin should be sealed: %v", err)
	}
	if err := AssertSealedChain(t.TempDir()); err == nil {
		t.Fatal("user-owned dir accepted as sealed")
	}
	if err := AssertSealedChain("/usr/../etc"); err == nil {
		t.Fatal("non-normalized path accepted")
	}
}

func TestOpenCreateExcl(t *testing.T) {
	tmp := t.TempDir()
	d, err := OpenDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// Normal creation, streaming write, mode check.
	f, err := d.OpenCreateExcl("stream.part", 0o640)
	if err != nil {
		t.Fatalf("OpenCreateExcl: %v", err)
	}
	if _, err := f.WriteString("hello stream"); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := os.Lstat(filepath.Join(tmp, "stream.part"))
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Mode().Perm(); got != 0o640 {
		t.Fatalf("mode = %o, want 0640", got)
	}

	// Duplicate name fails with os.ErrExist.
	if _, err := d.OpenCreateExcl("stream.part", 0o600); !errors.Is(err, os.ErrExist) {
		t.Fatalf("duplicate: got %v, want os.ErrExist", err)
	}

	// Symlink target is rejected.
	if err := os.Symlink("/tmp/nowhere", filepath.Join(tmp, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.OpenCreateExcl("link", 0o600); err == nil {
		t.Fatal("expected symlink refusal")
	}

	// Invalid path components (traversal, empty, dot, NUL) are rejected.
	for _, bad := range []string{"", ".", "..", "a/b", "../x", "a\x00b"} {
		if _, err := d.OpenCreateExcl(bad, 0o600); !errors.Is(err, fault.SafetyCheck) {
			t.Fatalf("bad name %q: got %v, want fault.SafetyCheck", bad, err)
		}
	}
}
