package flock

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestTryLockExclusive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "daemon.lock")
	l1, err := TryLock(p, 0o600)
	if err != nil {
		t.Fatalf("first lock failed: %v", err)
	}
	if _, err := TryLock(p, 0o600); !errors.Is(err, ErrLocked) {
		t.Fatalf("second lock expected ErrLocked, got %v", err)
	}
	if err := l1.Unlock(); err != nil {
		t.Fatalf("unlock failed: %v", err)
	}
	// Idempotent unlock.
	if err := l1.Unlock(); err != nil {
		t.Fatalf("second unlock failed: %v", err)
	}
	l2, err := TryLock(p, 0o600)
	if err != nil {
		t.Fatalf("re-lock after unlock failed: %v", err)
	}
	_ = l2.Unlock()
}

func TestTryLockRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.lock")
	if err := os.WriteFile(realFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "sym.lock")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatal(err)
	}
	l, err := TryLock(linkPath, 0o600)
	if l != nil {
		_ = l.Unlock()
	}
	if !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("TryLock on symlink err = %v, want ELOOP", err)
	}
}
