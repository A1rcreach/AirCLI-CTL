package server

import (
	"fmt"
	"net"
	"os"
	"os/user"
	"strconv"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
)

// Link opens connections to the daemon and presents the mutual
// credential of the CTL service (strategy). The daemon verifies it
// (daemon.Admission); mutual TLS will be a further Link with the
// certificate module.
type Link interface {
	Dial() (*apiclient.Client, error)
	// Private reports whether the link may carry secret plaintext (the
	// unix socket; TCP with the shared secret may not).
	Private() bool
}

// UnixLink dials api.sock: the kernel vouches for the CTL service
// account (SO_PEERCRED on the daemon side); nothing else to present.
type UnixLink struct{ Socket string }

// Dial connects to the socket.
func (l UnixLink) Dial() (*apiclient.Client, error) { return apiclient.Dial(l.Socket) }

// Private is true: the kernel vouches for both ends.
func (UnixLink) Private() bool { return true }

// SharedSecretLink dials the daemon's loopback TCP link and presents the
// current version of the hot-reloaded link key in the first frame. A
// rotation takes effect for the next dial; open connections stay up.
type SharedSecretLink struct {
	Addr string
	Keys *keyring.Ring
}

// Private is false: plaintext does not travel over TCP.
func (SharedSecretLink) Private() bool { return false }

// Dial connects and sends api.LinkHello.
func (l SharedSecretLink) Dial() (*apiclient.Client, error) {
	c, err := net.DialTimeout("tcp", l.Addr, 5*time.Second)
	if err != nil {
		return nil, &apiclient.UnavailableError{Err: err}
	}
	k := l.Keys.Current()
	if err := api.WriteFrame(c, api.LinkHello{Version: k.Version, Proof: keyring.Proof(k)}); err != nil {
		c.Close()
		return nil, &apiclient.UnavailableError{Err: err}
	}
	return apiclient.Wrap(c), nil
}

// NewLink builds the link the configuration selects (factory); open loads
// the link key file (with its owner/mode policy and inotify watch).
func NewLink(c LinkConfig, open func(path string) (*keyring.Ring, error)) (Link, error) {
	switch c.Mode {
	case ModeUnix:
		return UnixLink{Socket: c.Socket}, nil
	case ModeTCP:
		r, err := open(c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("daemon.key_file: %w", err)
		}
		return SharedSecretLink{Addr: c.Addr, Keys: r}, nil
	}
	return nil, fmt.Errorf("daemon.mode %q", c.Mode)
}

// Listen opens the gateway-facing listener: a unix socket with mode 0660
// and the gateway's group, or loopback TCP.
func Listen(c ListenConfig) (net.Listener, error) {
	if c.Mode == ModeTCP {
		return net.Listen("tcp", c.Addr)
	}
	g, err := user.LookupGroup(c.Group)
	if err != nil {
		return nil, fmt.Errorf("listen.group: %w", err)
	}
	gid, _ := strconv.Atoi(g.Gid)
	_ = os.Remove(c.Path)
	l, err := net.Listen("unix", c.Path)
	if err != nil {
		return nil, err
	}
	if err := os.Chown(c.Path, -1, gid); err != nil {
		l.Close()
		return nil, fmt.Errorf("listen.group: %w", err)
	}
	if err := os.Chmod(c.Path, 0o660); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
