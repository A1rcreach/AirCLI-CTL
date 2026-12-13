package daemon

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
)

// Admission establishes who is at the other end of an accepted
// connection (strategy) and returns the connection to serve it on. The
// default is the kernel's word on api.sock (SO_PEERCRED); the
// alternatives for the CTL service are loopback TCP whose first frame
// proves the shared link secret, and mutual TLS on any address (the
// handshake proves the peer against the daemon's link CA).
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

// SharedSecretAdmission admits a TCP link connection: its first frame
// must be api.LinkHello carrying a key version and proof the hot-reloaded
// link key accepts (the current version, or the previous one during its
// grace period; compared in constant time, never logged). The connection
// then counts as Peer. Admission happens once per connection, so a
// rotation never drops an established one.
type SharedSecretAdmission struct {
	Keys  *keyring.Ring
	Peer  access.Peer
	Clock clock.Clock
	// Timeout bounds the wait for the hello frame (0 = 5s).
	Timeout time.Duration
}

// ErrLinkProof is returned for a connection without a valid link proof.
var ErrLinkProof = errors.New("link proof missing or wrong")

// Admit reads and checks the hello frame.
func (a SharedSecretAdmission) Admit(c net.Conn) (net.Conn, access.Peer, error) {
	t := a.Timeout
	if t == 0 {
		t = 5 * time.Second
	}
	_ = c.SetReadDeadline(a.Clock.Now().Add(t))
	defer c.SetReadDeadline(time.Time{})
	raw, err := api.ReadFrame(c)
	if err != nil {
		return nil, access.Peer{}, ErrLinkProof
	}
	var h api.LinkHello
	if api.DecodeStrict(raw, &h) != nil || !a.Keys.Verify(h.Version, h.Proof) {
		return nil, access.Peer{}, ErrLinkProof
	}
	p := a.Peer
	p.TCP = true
	return c, p, nil
}

// MutualTLSAdmission admits a link connection by its TLS handshake:
// Config (linkca.CA.ServerConfig) requires a client certificate of the
// daemon's link CA, of the link's name, issued and not revoked. The
// connection then counts as Peer; it is served over TLS.
type MutualTLSAdmission struct {
	Config *tls.Config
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
	p.TCP = true
	return tc, p, nil
}
