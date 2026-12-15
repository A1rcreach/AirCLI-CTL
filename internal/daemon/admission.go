package daemon

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

// Admission establishes who is at the other end of an accepted
// connection (strategy) and returns the connection to serve it on. The
// default is the kernel's word on api.sock (SO_PEERCRED); the
// alternative for the control service is mutual TLS on any address (the
// handshake proves the peer against the host agent's link CA).
type Admission interface {
	Admit(c net.Conn) (net.Conn, access.Peer, error)
}

// PeerCredAdmission reads SO_PEERCRED from a unix connection.
type PeerCredAdmission struct{}

// Admit returns the kernel-reported peer.
func (PeerCredAdmission) Admit(c net.Conn) (net.Conn, access.Peer, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return nil, access.Peer{}, errors.New("peer credentials need a unix connection")
	}
	p, err := PeerCred(uc)
	return c, p, err
}

// MutualTLSAdmission admits a link connection by its TLS handshake:
// Config (linkca.CA.ServerConfig) requires a client certificate of the
// host agent's link CA, of the link's name, issued and not revoked. The
// connection then counts as Peer with that certificate (Peer.Cert, which
// Server checks again at every frame); it is served over TLS.
type MutualTLSAdmission struct {
	Config *tls.Config
	Link   string // api.ChannelCTL
	Peer   access.Peer
	Clock  clock.Clock
	// Timeout bounds the handshake (0 = 5s).
	Timeout time.Duration
}

// Admit runs the handshake.
func (a MutualTLSAdmission) Admit(c net.Conn) (net.Conn, access.Peer, error) {
	t := a.Timeout
	if t == 0 {
		t = 5 * time.Second
	}
	tc := tls.Server(c, a.Config)
	_ = c.SetDeadline(a.Clock.Now().Add(t))
	if err := tc.Handshake(); err != nil {
		return nil, access.Peer{}, fmt.Errorf("mutual TLS: %w", err)
	}
	_ = c.SetDeadline(time.Time{})
	p := a.Peer
	p.Cert = access.Cert{Link: a.Link, Serial: tc.ConnectionState().PeerCertificates[0].SerialNumber.Text(16)}
	return tc, p, nil
}
