package flock

import (
	"errors"
	"path/filepath"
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
