// Package daemon is the airctld transport: socket activation, kernel peer
// credentials and request framing. Dispatch, authorization and audit
// belong to app/core.
package daemon

import (
	"errors"
	"fmt"
	"net"
	"os"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/activation"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/peercred"
)

// ActivatedListener returns the single socket systemd passes
// (airctld.socket, primitive/activation).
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

// Listen creates a unix socket at path (tests and manual runs).
func Listen(path string, mode os.FileMode) (*net.UnixListener, error) {
	_ = os.Remove(path)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// PeerCred reads SO_PEERCRED from a unix connection.
func PeerCred(c *net.UnixConn) (access.Peer, error) {
	p, err := peercred.Of(c)
	return access.Peer{UID: p.UID, GID: p.GID, PID: p.PID}, err
}

// Notify sends a state string to systemd's notify socket, if any.
func Notify(state string) error {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil
	}
	if addr[0] == '@' {
		addr = "\x00" + addr[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte(state))
	return err
}
