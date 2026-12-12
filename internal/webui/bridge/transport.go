package bridge

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/peercred"
)

// ProofHeader carries the shared-secret gateway proof (TCP transport).
const ProofHeader = "X-AirCreach-Gateway"

// Transport is how requests reach the bridge from the gateway and how
// the bridge proves each one came from the gateway (strategy: unix
// socket + SO_PEERCRED by default; loopback TCP with a shared secret or
// mutual TLS as the alternative).
type Transport interface {
	// Listen opens the listener.
	Listen() (net.Listener, error)
	// ConnContext records per-connection facts Verify needs.
	ConnContext(ctx context.Context, c net.Conn) context.Context
	// Verify rejects a request that did not come from the gateway.
	Verify(r *http.Request) error
}

// ErrNotGateway is returned by Verify for a request without valid proof.
var ErrNotGateway = errors.New("request did not come from the gateway")

// Files reads the credential files a transport needs.
type Files func(path string) ([]byte, error)

// NewTransport builds the transport the configuration selects (factory).
func NewTransport(t TransportConfig, read Files) (Transport, error) {
	switch t.Mode {
	case ModeUnix:
		u, err := user.Lookup(t.Unix.PeerUser)
		if err != nil {
			return nil, fmt.Errorf("transport.unix.peer_user: %w", err)
		}
		g, err := user.LookupGroup(t.Unix.Group)
		if err != nil {
			return nil, fmt.Errorf("transport.unix.group: %w", err)
		}
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(g.Gid)
		return &UnixSocket{Path: t.Unix.Path, GID: gid, PeerUID: uint32(uid)}, nil
	case ModeTCP:
		switch t.TCP.Trust {
		case TrustSharedSecret:
			b, err := read(t.TCP.SharedSecret.File)
			if err != nil {
				return nil, fmt.Errorf("transport.tcp.shared_secret.file: %w", err)
			}
			if len(b) < 32 {
				return nil, errors.New("transport.tcp.shared_secret.file: the proof must be at least 32 bytes")
			}
			return &SharedSecret{Addr: t.TCP.Listen, Proof: b}, nil
		case TrustMutualTLS:
			return newMutualTLS(t.TCP.Listen, *t.TCP.MutualTLS, read)
		}
	}
	return nil, fmt.Errorf("transport: unknown mode %q", t.Mode)
}

// UnixSocket is the default transport: a 0660 socket owned by the
// gateway's group; only connections whose SO_PEERCRED uid is the gateway
// account are served.
type UnixSocket struct {
	Path    string
	GID     int
	PeerUID uint32
}

type peerKey struct{}

// Listen creates the socket with mode 0660 and the gateway's group.
func (u *UnixSocket) Listen() (net.Listener, error) {
	_ = os.Remove(u.Path)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: u.Path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chown(u.Path, -1, u.GID); err != nil {
		l.Close()
		return nil, fmt.Errorf("socket group: %w", err)
	}
	if err := os.Chmod(u.Path, 0o660); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// ConnContext stores the kernel peer uid of the connection.
func (u *UnixSocket) ConnContext(ctx context.Context, c net.Conn) context.Context {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return ctx
	}
	p, err := peercred.Of(uc)
	if err != nil {
		return ctx
	}
	return context.WithValue(ctx, peerKey{}, p.UID)
}

// Verify accepts only the gateway account's connections.
func (u *UnixSocket) Verify(r *http.Request) error {
	uid, ok := r.Context().Value(peerKey{}).(uint32)
	if !ok || uid != u.PeerUID {
		return ErrNotGateway
	}
	return nil
}

// SharedSecret is the TCP alternative with a proof header: the gateway
// adds ProofHeader to every forwarded request (after stripping any the
// client sent); the bridge compares it in constant time and never logs it.
type SharedSecret struct {
	Addr  string
	Proof []byte
}

// Listen listens on the loopback address.
func (s *SharedSecret) Listen() (net.Listener, error) { return net.Listen("tcp", s.Addr) }

// ConnContext adds nothing.
func (s *SharedSecret) ConnContext(ctx context.Context, _ net.Conn) context.Context { return ctx }

// Verify checks the proof header and removes it from the request.
func (s *SharedSecret) Verify(r *http.Request) error {
	got := r.Header.Values(ProofHeader)
	r.Header.Del(ProofHeader)
	if len(got) != 1 || subtle.ConstantTimeCompare([]byte(got[0]), s.Proof) != 1 {
		return ErrNotGateway
	}
	return nil
}

// MutualTLS is the TCP alternative with client certificates: the bridge
// only completes TLS handshakes with a certificate signed by the link's
// private CA.
type MutualTLS struct {
	Addr string
	TLS  *tls.Config
}

func newMutualTLS(listen string, c MutualTLSConfig, read Files) (*MutualTLS, error) {
	ca, err := read(c.ClientCA)
	if err != nil {
		return nil, fmt.Errorf("transport.tcp.mutual_tls.client_ca_file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("transport.tcp.mutual_tls.client_ca_file: no PEM certificate")
	}
	certPEM, err := read(c.Cert)
	if err != nil {
		return nil, fmt.Errorf("transport.tcp.mutual_tls.cert_file: %w", err)
	}
	keyPEM, err := read(c.Key)
	if err != nil {
		return nil, fmt.Errorf("transport.tcp.mutual_tls.key_file: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("transport.tcp.mutual_tls: %w", err)
	}
	return &MutualTLS{Addr: listen, TLS: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}}, nil
}

// Listen listens on the loopback address with TLS.
func (m *MutualTLS) Listen() (net.Listener, error) {
	l, err := net.Listen("tcp", m.Addr)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(l, m.TLS), nil
}

// ConnContext adds nothing (the handshake result is on the request).
func (m *MutualTLS) ConnContext(ctx context.Context, _ net.Conn) context.Context { return ctx }

// Verify requires a verified client certificate chain.
func (m *MutualTLS) Verify(r *http.Request) error {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return ErrNotGateway
	}
	return nil
}
