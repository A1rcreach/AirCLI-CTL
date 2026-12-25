package daemon_test

import (
	"errors"
	"net"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/daemon"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/flock"
)

func TestListenFlockPreventsDoubleStartAndProtectsActiveSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "airctld.sock")

	l1, err := daemon.Listen(sock, 0o600)
	if err != nil {
		t.Fatalf("first Listen failed: %v", err)
	}
	defer l1.Close()

	// Accept one connection in background to prove l1 stays alive.
	accepted := make(chan error, 1)
	go func() {
		c, err := l1.Accept()
		if err == nil {
			_ = c.Close()
		}
		accepted <- err
	}()

	// Second concurrent starter must fail with flock.ErrLocked and must NOT
	// remove the active socket.
	l2, err := daemon.Listen(sock, 0o600)
	if !errors.Is(err, flock.ErrLocked) {
		if l2 != nil {
			_ = l2.Close()
		}
		t.Fatalf("second Listen expected flock.ErrLocked, got l2=%v err=%v", l2, err)
	}

	// Active socket of l1 must still be dialable.
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("active socket broken after rejected second start: %v", err)
	}
	_ = conn.Close()
	if err := <-accepted; err != nil {
		t.Fatalf("l1 accept failed: %v", err)
	}

	// After l1 closes and releases flock, a new listener succeeds.
	if err := l1.Close(); err != nil {
		t.Fatalf("l1 Close failed: %v", err)
	}
	l3, err := daemon.Listen(sock, 0o600)
	if err != nil {
		t.Fatalf("third Listen after close failed: %v", err)
	}
	_ = l3.Close()
}
