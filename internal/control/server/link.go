package server

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/tlsbundle"
)

// Link opens connections to the host agent and presents the mutual
// credential of the control service (strategy). The host agent verifies it
// (daemon.Admission).
type Link interface {
	Dial() (*apiclient.Client, error)
	// Private reports whether the link may carry secret plaintext (the
	// unix socket; TCP may not).
	Private() bool
}

// UnixLink dials api.sock: the kernel vouches for the control service
// account (SO_PEERCRED on the host agent side); nothing else to present.
type UnixLink struct{ Socket string }

// Dial connects to the socket.
func (l UnixLink) Dial() (*apiclient.Client, error) { return apiclient.Dial(l.Socket) }

// Private is true: the kernel vouches for both ends.
func (UnixLink) Private() bool { return true }

// MutualTLSLink dials the host agent over TLS 1.3 with the client bundle the
// host agent's link CA issued (read again for every connection, so a
// rotation or renewal takes effect for the next dial) and verifies the
// host agent's certificate against the bundle's CA, by its link name.
type MutualTLSLink struct {
	Addr   string
	Bundle string
}

// Private is false: a plan carrying plaintext travels only over the local
// unix socket (the host agent refuses it on any TCP peer), whatever the
// transport's own encryption.
func (MutualTLSLink) Private() bool { return false }

// Dial connects and completes the handshake.
func (l MutualTLSLink) Dial() (*apiclient.Client, error) {
	b, err := os.ReadFile(l.Bundle)
	if err != nil {
		return nil, &apiclient.UnavailableError{Err: err}
	}
	cfg, err := tlsbundle.ClientConfig(b, api.LinkServerName)
	clear(b)
	if err != nil {
		return nil, &apiclient.UnavailableError{Err: err}
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", l.Addr, cfg)
	if err != nil {
		return nil, &apiclient.UnavailableError{Err: err}
	}
	return apiclient.Wrap(c), nil
}

// NewLink builds the link the configuration selects (factory).
func NewLink(c ChannelConfig) (Link, error) {
	switch c.Mode {
	case ModeUnix:
		return UnixLink{Socket: c.Socket}, nil
	case ModeTCP:
		return MutualTLSLink{Addr: c.Addr, Bundle: c.CertFile}, nil
	}
	return nil, fmt.Errorf("agent.mode %q", c.Mode)
}

// Listen opens the gateway-facing listener: a unix socket with mode 0600
// (the gateway runs as this service's account), or loopback TCP.
func Listen(c ListenConfig) (net.Listener, error) {
	if c.Mode == ModeTCP {
		return net.Listen("tcp", c.Addr)
	}
	_ = os.Remove(c.Path)
	l, err := net.Listen("unix", c.Path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(c.Path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
