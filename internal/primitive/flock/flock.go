// Package flock provides non-blocking exclusive advisory file locks via flock(2).
package flock

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// ErrLocked is returned when another process already holds the lock file.
var ErrLocked = errors.New("flock: resource already locked")

// Lock represents an acquired exclusive flock(2) on an open file descriptor.
type Lock struct {
	mu   sync.Mutex
	f    *os.File
	path string
}

// TryLock opens or creates path and acquires a non-blocking exclusive flock(2).
// If another holder owns the lock, ErrLocked is returned without modifying any
// sibling files.
func TryLock(path string, mode os.FileMode) (*Lock, error) {
	if mode == 0 {
		mode = 0o600
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, mode)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", path, err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, fmt.Errorf("%w: %s", ErrLocked, path)
		}
		return nil, fmt.Errorf("flock %s: %w", path, err)
	}
	return &Lock{f: f, path: path}, nil
}

// Path returns the path of the lock file.
func (l *Lock) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Unlock releases the flock and closes the underlying descriptor.
// It is safe to call multiple times. The lock file itself is intentionally left
// on disk so concurrent waiters always synchronize on the same inode.
func (l *Lock) Unlock() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil
	unlockErr := unix.Flock(int(f.Fd()), unix.LOCK_UN)
	closeErr := f.Close()
	return errors.Join(unlockErr, closeErr)
}
