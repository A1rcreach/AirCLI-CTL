package daemon

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Admission establishes who is at the other end of an accepted
// connection (strategy). The default is the kernel's word on api.sock
// (SO_PEERCRED); the alternative for the CTL service is loopback TCP
// whose first frame proves the shared link secret. Mutual TLS will be a
// third Admission (its handshake proves the peer) when the certificate
// module exists.
type Admission interface {
	Admit(c net.Conn) (access.Peer, error)
}

// PeerCredAdmission reads SO_PEERCRED from a unix connection.
type PeerCredAdmission struct{}

// Admit returns the kernel-reported peer.
func (PeerCredAdmission) Admit(c net.Conn) (access.Peer, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return access.Peer{}, errors.New("peer credentials need a unix connection")
	}
	return PeerCred(uc)
}

// SharedSecretAdmission admits a TCP connection of the CTL service: its
// first frame must be api.LinkHello carrying the link secret (compared
// in constant time, never logged); the connection then counts as the CTL
// service account (Peer).
type SharedSecretAdmission struct {
	Secret []byte
	Peer   access.Peer
	Clock  port.Clock
	// Timeout bounds the wait for the hello frame (0 = 5s).
	Timeout time.Duration
}

// ErrLinkProof is returned for a connection without a valid link proof.
var ErrLinkProof = errors.New("link proof missing or wrong")

// Admit reads and checks the hello frame.
func (a SharedSecretAdmission) Admit(c net.Conn) (access.Peer, error) {
	t := a.Timeout
	if t == 0 {
		t = 5 * time.Second
	}
	_ = c.SetReadDeadline(a.Clock.Now().Add(t))
	defer c.SetReadDeadline(time.Time{})
	raw, err := api.ReadFrame(c)
	if err != nil {
		return access.Peer{}, ErrLinkProof
	}
	var h api.LinkHello
	if api.DecodeStrict(raw, &h) != nil || subtle.ConstantTimeCompare([]byte(h.Proof), []byte(hex.EncodeToString(a.Secret))) != 1 {
		return access.Peer{}, ErrLinkProof
	}
	return a.Peer, nil
}
