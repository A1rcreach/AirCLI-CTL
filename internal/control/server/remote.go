package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
)

// ViaRemote is the channel of the remote CLI entry's requests.
const ViaRemote = "remote-cli"

// Remote serves the remote CLI entry: a TCP listener remote airctl
// instances connect to. A connection is admitted once, by the entry's
// mutual TLS (RemoteAdmission), and its client certificate is checked
// again before every request (Recheck), so a revocation holds from the
// next request on. Every request then names the channel
// remote-cli and carries the session token of the account signed in with
// "identity login --remote" (none for login itself), resolved like a web
// session.
type Remote struct {
	Admission RemoteAdmission
	Bearer    Bearer
	Dispatch  Dispatch
	NewID     func() string
	// Sessions binds each connection to a transport session for JIT.
	// Login-bound grants (Bearer → Caller.Session) are revoked only via
	// identity OnSessionsEnded for that login sessionID; transport End
	// does not touch them.
	Sessions SessionLifecycle
	Log      *slog.Logger
}

// RemoteAdmission admits a remote CLI connection and returns the
// connection to serve (the TLS session) and the client certificate it
// presented; Recheck asks again whether that certificate is current.
type RemoteAdmission interface {
	Admit(ctx context.Context, c net.Conn) (net.Conn, RemotePeer, error)
	Recheck(ctx context.Context, p RemotePeer) error
}

// RemotePeer is the client certificate a remote CLI connection presented.
type RemotePeer struct {
	Serial     string
	CommonName string
}

// timeout bounds the admission of a connection (0 = 5s).
func timeout(t time.Duration) time.Duration {
	if t == 0 {
		return 5 * time.Second
	}
	return t
}

// TLSAdmission admits by mutual TLS 1.3: the entry presents the server
// certificate of its bundle (read again for every connection, so the
// host agent's renewal and rotation take effect at once) and requires a client
// certificate the bundle's CA signed; the host agent then checks it is a
// current remote CLI certificate (Verify: system.remote.verify); Recheck
// asks the same before every request.
type TLSAdmission struct {
	Bundle  string
	Verify  func(ctx context.Context, serial, commonName string) (string, error)
	Now     func() time.Time
	Timeout time.Duration
	cache   *tlsBundleCache
}

// Admit runs the handshake under the timeout.
func (t TLSAdmission) Admit(ctx context.Context, c net.Conn) (net.Conn, RemotePeer, error) {
	cache := t.cache
	if cache == nil {
		cache = &tlsBundleCache{}
	}
	cfg, err := cache.loadServer(t.Bundle)
	if err != nil {
		return nil, RemotePeer{}, err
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
		return nil, RemotePeer{}, err
	}
	_ = c.SetDeadline(time.Time{})
	leaf := tc.ConnectionState().PeerCertificates[0]
	return tc, RemotePeer{Serial: leaf.SerialNumber.Text(16), CommonName: leaf.Subject.CommonName}, nil
}

// Recheck asks the host agent again whether p is a current remote CLI
// certificate.
func (t TLSAdmission) Recheck(ctx context.Context, p RemotePeer) error {
	_, err := t.Verify(ctx, p.Serial, p.CommonName)
	return err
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
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = raw.Close()
		case <-done:
		}
	}()
	defer close(done)

	c, peer, err := s.Admission.Admit(ctx, raw)
	if err != nil {
		s.Log.Warn("remote cli: connection not admitted", "remote", raw.RemoteAddr().String(), "err", err)
		if _, isTLS := s.Admission.(TLSAdmission); !isTLS {
			_ = api.WriteFrame(raw, api.Response{Error: api.ErrorText(api.CodeDenied, api.Detail("err.detail.http.not_admitted"), "connection not admitted")})
		}
		return
	}
	defer c.Close()

	sessionID := ""
	if s.NewID != nil {
		sessionID = s.NewID()
	}
	if sessionID != "" && s.Sessions != nil {
		leave := s.Sessions.Enter(sessionID)
		defer leave()
		defer func() {
			endCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			if err := s.Sessions.End(endCtx, sessionID); err != nil {
				s.Log.Error("remote session end revoke failed", "session_id", sessionID, "err", err)
			}
		}()
		ctx = module.WithTransportSession(ctx, sessionID)
	}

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
		if err := s.Admission.Recheck(ctx, peer); err != nil {
			s.Log.Warn("remote cli: certificate no longer valid", "remote", raw.RemoteAddr().String(), "serial", peer.Serial, "err", err)
			_ = api.WriteFrame(c, api.Response{ID: req.ID, Error: api.ErrorText(api.CodeDenied, api.Detail("err.detail.cert.revoked"), "certificate revoked")})
			return
		}
		if req.Via != ViaRemote || req.Confirm != "" || req.Acting != nil {
			_ = api.WriteFrame(c, api.Response{ID: req.ID, Error: api.ErrorText(api.CodeInvalid, api.Detail("err.detail.http.remote_channel", "channel", fmt.Sprint(ViaRemote)), fmt.Sprintf("the remote CLI entry takes channel %s, no web confirmation and no acting user", ViaRemote))})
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
		// a session operation reads its input frames off this connection
		// and owns it: the connection closes when the session ends
		rctx := module.WithInbound(ctx, func() ([]byte, error) { return api.ReadFrame(c) })
		s.Dispatch(rctx, caller, s.NewID(), req, func(r api.Response) bool {
			if alive && api.WriteFrame(c, r) != nil {
				alive = false
			}
			return alive
		})
		if api.Ops[req.Op].Session {
			return
		}
		if !alive {
			return
		}
	}
}
