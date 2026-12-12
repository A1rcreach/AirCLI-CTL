package ctlservice

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"strconv"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
)

// Link opens connections to the daemon and presents the mutual
// credential of the CTL service (strategy). The daemon verifies it
// (daemon.Admission); mutual TLS will be a further Link with the
// certificate module.
type Link interface {
	Dial() (*apiclient.Client, error)
}

// UnixLink dials api.sock: the kernel vouches for the CTL service
// account (SO_PEERCRED on the daemon side); nothing else to present.
type UnixLink struct{ Socket string }

// Dial connects to the socket.
func (l UnixLink) Dial() (*apiclient.Client, error) { return apiclient.Dial(l.Socket) }

// SharedSecretLink dials the daemon's loopback TCP link and presents the
// shared link secret in the first frame.
type SharedSecretLink struct {
	Addr   string
	Secret []byte
}

// Dial connects and sends api.LinkHello.
func (l SharedSecretLink) Dial() (*apiclient.Client, error) {
	c, err := net.DialTimeout("tcp", l.Addr, 5*time.Second)
	if err != nil {
		return nil, &apiclient.UnavailableError{Err: err}
	}
	if err := api.WriteFrame(c, api.LinkHello{Proof: hex.EncodeToString(l.Secret)}); err != nil {
		c.Close()
		return nil, &apiclient.UnavailableError{Err: err}
	}
	return apiclient.Wrap(c), nil
}

// NewLink builds the link the configuration selects (factory).
func NewLink(c LinkConfig, read func(string) ([]byte, error)) (Link, error) {
	switch c.Mode {
	case ModeUnix:
		return UnixLink{Socket: c.Socket}, nil
	case ModeTCP:
		b, err := read(c.SecretFile)
		if err != nil {
			return nil, fmt.Errorf("daemon.secret_file: %w", err)
		}
		if len(b) < 32 {
			return nil, errors.New("daemon.secret_file: the link secret must be at least 32 bytes")
		}
		return SharedSecretLink{Addr: c.Addr, Secret: b}, nil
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
