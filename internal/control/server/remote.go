package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/tlsbundle"
)

// ViaRemote is the channel of the remote CLI entry's requests.
const ViaRemote = "cli-remote"

// Remote serves the remote CLI entry: a TCP listener remote airctl
// instances connect to. A connection is admitted once, by the entry's
// strategy (RemoteAdmission: the shared link key on loopback, or mutual
// TLS on any address). Every request then names the channel cli-remote
// and carries the session token of the account signed in with "identity
// login --remote" (none for login itself), resolved like a web session.
type Remote struct {
	Admission RemoteAdmission
	Bearer    Bearer
	Dispatch  Dispatch
	NewID     func() string
	Log       *slog.Logger
}

// RemoteAdmission admits a remote CLI connection and returns the
// connection to serve (the TLS session for mutual TLS).
type RemoteAdmission interface {
	Admit(ctx context.Context, c net.Conn) (net.Conn, error)
	// LoopbackOnly reports whether the strategy is for a loopback
	// listener only.
	LoopbackOnly() bool
}

// timeout bounds the admission of a connection (0 = 5s).
func timeout(t time.Duration) time.Duration {
	if t == 0 {
		return 5 * time.Second
	}
	return t
}

// HelloAdmission admits by the first frame proving the hot-reloaded link
// key (api.LinkHello; the current version, or the previous one during its
// grace period). The proof is compared in constant time and never logged.
type HelloAdmission struct {
	Keys    *keyring.Ring
	Now     func() time.Time
	Timeout time.Duration
}

// LoopbackOnly is true: the shared secret travels in the clear.
func (HelloAdmission) LoopbackOnly() bool { return true }

// Admit reads and checks the hello frame.
func (h HelloAdmission) Admit(_ context.Context, c net.Conn) (net.Conn, error) {
	_ = c.SetReadDeadline(h.Now().Add(timeout(h.Timeout)))
	defer c.SetReadDeadline(time.Time{})
	raw, err := api.ReadFrame(c)
	if err != nil {
		return nil, err
	}
	var hello api.LinkHello
	if api.DecodeStrict(raw, &hello) != nil || !h.Keys.Verify(hello.Version, hello.Proof) {
		return nil, errors.New("link key not proven")
	}
	return c, nil
}

// TLSAdmission admits by mutual TLS 1.3: the entry presents the server
// certificate of its bundle (read again for every connection, so the
// daemon's renewal and rotation take effect at once) and requires a client
// certificate the bundle's CA signed; the daemon then checks it is a
// current remote CLI certificate (Verify: system.remote.verify), so a
// revocation holds from the next connection on.
type TLSAdmission struct {
	Bundle  string
	Verify  func(ctx context.Context, serial, commonName string) (string, error)
	Now     func() time.Time
	Timeout time.Duration
}

// LoopbackOnly is false: the channel is encrypted and both ends
// authenticated.
func (TLSAdmission) LoopbackOnly() bool { return false }

// Admit runs the handshake under the timeout.
func (t TLSAdmission) Admit(ctx context.Context, c net.Conn) (net.Conn, error) {
	b, err := os.ReadFile(t.Bundle)
	if err != nil {
		return nil, err
	}
	cfg, err := tlsbundle.ServerConfig(b)
	clear(b)
	if err != nil {
		return nil, err
	}
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("no client certificate")
		}
		leaf := cs.PeerCertificates[0]
		_, err := t.Verify(ctx, leaf.SerialNumber.Text(16), leaf.Subject.CommonName)
		return err
	}
	tc := tls.Server(c, cfg)
	_ = c.SetDeadline(t.Now().Add(timeout(t.Timeout)))
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return tc, nil
}

// ListenRemote listens on addr; a loopback-only strategy refuses any
// other address.
func ListenRemote(addr string, a RemoteAdmission) (net.Listener, error) {
	if a.LoopbackOnly() {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil || !ap.Addr().IsLoopback() {
			return nil, fmt.Errorf("remote_cli.listen %q: want a loopback address:port", addr)
		}
	}
	return net.Listen("tcp", addr)
}

// Serve accepts connections until l is closed.
func (s *Remote) Serve(ctx context.Context, l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.conn(ctx, c)
	}
}

func (s *Remote) conn(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	c, err := s.Admission.Admit(ctx, raw)
	if err != nil {
		s.Log.Warn("remote cli: connection not admitted", "remote", raw.RemoteAddr().String(), "err", err)
		_ = api.WriteFrame(raw, api.Response{Error: api.Errorf(api.CodeDenied, "connection not admitted")})
		return
	}
	defer c.Close()
	for {
		frame, err := api.ReadFrame(c)
		if err != nil {
			return
		}
		var req api.Request
		if derr := api.DecodeStrict(frame, &req); derr != nil {
			_ = api.WriteFrame(c, api.Response{Error: api.AsError(derr)})
			return
		}
		if req.Via != ViaRemote || req.Confirm != "" || req.Acting != nil {
			_ = api.WriteFrame(c, api.Response{ID: req.ID, Error: api.Errorf(api.CodeInvalid, "the remote CLI entry takes channel %s, no web confirmation and no acting user", ViaRemote)})
			return
		}
		caller := module.Caller{Delegate: did.RemoteCLI, Via: ViaRemote}
		if req.Token != "" {
			caller, err = s.Bearer(ctx, req.Token, did.RemoteCLI, ViaRemote)
			if err != nil {
				_ = api.WriteFrame(c, api.Response{ID: req.ID, Error: api.AsError(err)})
				continue
			}
		}
		req.Token, req.Via = "", ""
		alive := true
		s.Dispatch(ctx, caller, s.NewID(), req, func(r api.Response) bool {
			if alive && api.WriteFrame(c, r) != nil {
				alive = false
			}
			return alive
		})
		if !alive {
			return
		}
	}
}
