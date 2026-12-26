// Package daemon is the airctld transport: socket activation, kernel peer
// credentials and request framing. Dispatch, authorization and audit
// belong to app/core.
package daemon

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/activation"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/flock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/peercred"
)

// LockedListener wraps a UnixListener with an exclusive sidecar flock(2) lock
// that is held for the listener's lifetime and released on Close.
type LockedListener struct {
	*net.UnixListener
	lock      *flock.Lock
	closeOnce sync.Once
	closeErr  error
}

// Close closes the unix socket listener and releases the sidecar flock lock.
func (l *LockedListener) Close() error {
	l.closeOnce.Do(func() {
		var uerr, lerr error
		if l.UnixListener != nil {
			uerr = l.UnixListener.Close()
		}
		if l.lock != nil {
			lerr = l.lock.Unlock()
		}
		l.closeErr = errors.Join(uerr, lerr)
	})
	return l.closeErr
}

// ActivatedListener returns the single socket systemd passes
// (the host agent's socket unit, primitive/activation).
func ActivatedListener() (*net.UnixListener, error) {
	socks, err := activation.Sockets()
	if err != nil {
		return nil, err
	}
	if len(socks) != 1 {
		for _, s := range socks {
			s.File.Close()
		}
		return nil, fmt.Errorf("want one activated socket, got %d", len(socks))
	}
	l, err := net.FileListener(socks[0].File)
	socks[0].File.Close()
	if err != nil {
		return nil, err
	}
	ul, ok := l.(*net.UnixListener)
	if !ok {
		l.Close()
		return nil, errors.New("activated socket is not a unix socket")
	}
	return ul, nil
}

// Listen acquires an exclusive non-blocking sidecar flock (<path>.lock) before
// removing any stale socket file and binding the unix socket at path.
// A concurrent second starter fails with flock.ErrLocked without disturbing
// the active socket.
func Listen(path string, mode os.FileMode) (*LockedListener, error) {
	lock, err := flock.TryLock(path+".lock", 0o600)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(path)
	ul, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		_ = lock.Unlock()
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		_ = ul.Close()
		_ = lock.Unlock()
		return nil, err
	}
	return &LockedListener{UnixListener: ul, lock: lock}, nil
}

// PeerCred reads SO_PEERCRED from a unix connection.
func PeerCred(c *net.UnixConn) (access.Peer, error) {
	p, err := peercred.Of(c)
	return access.Peer{UID: p.UID, GID: p.GID, PID: p.PID}, err
}
