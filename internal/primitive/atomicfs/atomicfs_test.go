package atomicfs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAndCopyFile(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "a.txt")
	if err := WriteFile(dst, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "hello" {
		t.Fatalf("read back: %q %v", b, err)
	}
	dst2 := filepath.Join(dir, "b.txt")
	if err := CopyFile(dst, dst2, 0o600); err != nil {
		t.Fatal(err)
	}
	b2, err := os.ReadFile(dst2)
	if err != nil || string(b2) != "hello" {
		t.Fatalf("copy back: %q %v", b2, err)
	}
}

func TestCheckNoCollisionSymlinkAndHardlink(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "ctl.db")
	if err := os.WriteFile(realFile, []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "master.key")
	if err := os.Symlink(realFile, sym); err != nil {
		t.Fatal(err)
	}
	if err := CheckNoCollision(realFile, sym); err == nil {
		t.Fatal("expected symlink collision error")
	}
	hard := filepath.Join(dir, "master.hard")
	if err := os.Link(realFile, hard); err != nil {
		t.Fatal(err)
	}
	if err := CheckNoCollision(realFile, hard); err == nil {
		t.Fatal("expected hardlink collision error")
	}
	other := filepath.Join(dir, "distinct.key")
	if err := CheckNoCollision(realFile, other); err != nil {
		t.Fatalf("distinct paths should not collide: %v", err)
	}
}

func TestFileSlotAndCeremony(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "carrier.txt")
	compensated := false
	res, err := (Ceremony[*FileSlot, string]{
		Stage: func(context.Context) (*FileSlot, error) {
			return ReserveSlot(target, 0o600)
		},
		Verify: func(context.Context, *FileSlot) error {
			return errors.New("verify failed")
		},
		Commit: func(context.Context, *FileSlot) (string, error) {
			return "unreachable", nil
		},
		Compensate: func(_ context.Context, s *FileSlot, _ error) error {
			compensated = true
			return s.Abort()
		},
	}).Run(context.Background())
	if err == nil || res != "" || !compensated {
		t.Fatalf("expected verify failure + compensation, got res=%q err=%v comp=%v", res, err, compensated)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target should not exist after aborted ceremony: %v", err)
	}

	res, err = (Ceremony[*FileSlot, string]{
		Stage: func(context.Context) (*FileSlot, error) {
			return ReserveSlot(target, 0o600)
		},
		Commit: func(_ context.Context, s *FileSlot) (string, error) {
			return "ok", s.Commit([]byte("secret-carrier\n"))
		},
	}).Run(context.Background())
	if err != nil || res != "ok" {
		t.Fatalf("ceremony commit failed: res=%q err=%v", res, err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "secret-carrier\n" {
		t.Fatalf("unexpected target content: %q err=%v", got, err)
	}
}

func TestStageDirSwap(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "site")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "old.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := NewStageDir(parent, ".site-stage-*", 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Path(), "new.txt"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := st.SwapDir(target); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(target, "old.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old.txt should be gone: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(target, "new.txt")); err != nil || string(b) != "new" {
		t.Fatalf("new.txt mismatch: %q %v", b, err)
	}
}
