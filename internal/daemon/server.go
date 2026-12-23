package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime/debug"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

// MaxDelegate bounds the control service account's connections in total.
const MaxDelegate = 16

// Server is the socket transport: it accepts connections, reads kernel
// peer credentials, frames requests and hands each to Handler.
// It makes no authorization decision and writes no audit itself.

// Session is one admitted connection: transport limits plus request
// handling. Handle and Reject stay on the session so the transport never
// type-asserts into a concrete dispatcher session.
type Session interface {
	Delegate() bool
	Inbound(func() ([]byte, error))
	Handle(ctx context.Context, raw []byte, reply func(api.Response) bool) bool
	Reject(ctx context.Context, reason string, err error)
}

// Handler opens an admitted connection into a Session.
type Handler interface {
	Open(ctx context.Context, peer access.Peer) (Session, error)
}

// AsHandler adapts a dispatch.Dispatcher to Handler. The composition root
// must set Server.Handler explicitly; Server holds no Dispatcher.
func AsHandler(d *dispatch.Dispatcher) Handler {
	return dispatchHandler{d}
}

type dispatchHandler struct{ d *dispatch.Dispatcher }

type dispatchSession struct {
	d *dispatch.Dispatcher
	s *dispatch.Session
}

func (h dispatchHandler) Open(ctx context.Context, peer access.Peer) (Session, error) {
	s, err := h.d.Open(ctx, peer)
	if err != nil {
		return nil, err
	}
	return &dispatchSession{d: h.d, s: s}, nil
}

func (x *dispatchSession) Delegate() bool { return x.s.Delegate() }

func (x *dispatchSession) Inbound(next func() ([]byte, error)) { x.s.Inbound(next) }

func (x *dispatchSession) Handle(ctx context.Context, raw []byte, reply func(api.Response) bool) bool {
	return x.d.Handle(ctx, x.s, raw, reply)
}

func (x *dispatchSession) Reject(ctx context.Context, reason string, err error) {
	x.d.Reject(ctx, x.s, reason, err)
}

type Server struct {
	Handler Handler
	Log     *slog.Logger
	Clock   clock.Clock

	// IdleTimeout closes idle connections; MaxPerUID bounds connections
	// per uid. The control service's connections (all web users share its
	// uid) have their own bound, MaxDelegate.
	IdleTimeout time.Duration
	MaxPerUID   int
	// Certs answers whether a link client certificate is still valid
	// (app/linkca.CA.Valid, the check the handshake made; nil: no link).
	// A connection admitted by a certificate is asked again before each
	// request it sends and before each intermediate frame of a stream:
	// once revoked, the request in progress gets its final reply and the
	// connection is closed.
	Certs CertValidity

	connMu sync.Mutex
	perUID map[uint32]int
}

// CertValidity is the link CA's validity check.
type CertValidity interface {
	Valid(link, serial string) bool
}

// revoked reports whether peer was admitted by a certificate that is no
// longer valid.
func (s *Server) revoked(peer access.Peer) bool {
	return peer.Cert.Serial != "" && (s.Certs == nil || !s.Certs.Valid(peer.Cert.Link, peer.Cert.Serial))
}

var errRevoked = api.ErrorText(api.CodeDenied, api.Detail("err.detail.cert.revoked"), "certificate revoked")

// Serve accepts connections until ctx is cancelled; adm establishes the
// peer of each one.
func (s *Server) Serve(ctx context.Context, l net.Listener, adm Admission) error {
	s.connMu.Lock()
	if s.IdleTimeout == 0 {
		s.IdleTimeout = 60 * time.Second
	}
	if s.MaxPerUID == 0 {
		s.MaxPerUID = 16
	}
	if s.perUID == nil {
		s.perUID = map[uint32]int{}
	}
	s.connMu.Unlock()
	var wg sync.WaitGroup
	go func() { <-ctx.Done(); l.Close() }()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				wg.Wait()
				return nil
			}
			if isTimeout(err) {
				continue
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				// a panic in one connection never takes the host agent down
				if r := recover(); r != nil {
					s.Log.Error("panic recovered in connection", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
					c.Close()
				}
			}()
			s.handleConn(ctx, c, adm)
		}()
	}
}

func (s *Server) handleConn(ctx context.Context, c net.Conn, adm Admission) {
	defer c.Close()
	conn, peer, err := adm.Admit(c)
	if err != nil {
		s.Log.Error("admission", "remote", c.RemoteAddr().String(), "err", err)
		return
	}
	// served on what admission returned (TLS for a mutual TLS link)
	defer conn.Close()
	c = conn
	sess, err := s.Handler.Open(ctx, peer)
	if err != nil {
		_ = api.WriteFrame(c, api.Response{OK: false, Error: api.AsError(err)})
		return
	}
	limit := s.MaxPerUID
	if sess.Delegate() {
		limit = MaxDelegate
	}
	s.connMu.Lock()
	if s.perUID[peer.UID] >= limit {
		s.connMu.Unlock()
		_ = api.WriteFrame(c, api.Response{OK: false, Error: api.ErrorText(api.CodeDenied, api.Detail("err.detail.http.too_many_connections"), "too many connections")})
		return
	}
	s.perUID[peer.UID]++
	s.connMu.Unlock()
	defer func() { s.connMu.Lock(); s.perUID[peer.UID]--; s.connMu.Unlock() }()
	reply := func(r api.Response) bool {
		if r.More && s.revoked(peer) {
			_ = api.WriteFrame(c, api.Response{ID: r.ID, OK: false, Error: errRevoked})
			return false
		}
		return api.WriteFrame(c, r) == nil
	}
	// The connection's requests run on a context that ends when the peer
	// hangs up: a reader waits for the next frame while a request runs, so
	// a long wait (events.fetch) or a stream ends with its peer instead of
	// holding the connection slot. Requests still run one at a time; the
	// idle deadline applies only between them.
	conCtx, hangUp := context.WithCancel(ctx)
	defer hangUp()
	frames := make(chan frame, 1)
	sess.Inbound(func() ([]byte, error) {
		select {
		case f := <-frames:
			return f.raw, f.err
		case <-conCtx.Done():
			return nil, conCtx.Err()
		}
	})
	_ = c.SetReadDeadline(s.Clock.Now().Add(s.IdleTimeout))
	go func() {
		for {
			raw, err := api.ReadFrame(c)
			if err != nil {
				// Audit a bad frame here: hangUp cancels the main loop's
				// receive, so Reject would race away if left to it alone.
				if !errors.Is(err, io.EOF) && !isTimeout(err) {
					sess.Reject(ctx, "bad frame", err)
				}
				hangUp()
				select {
				case frames <- frame{raw, err}:
				default:
				}
				return
			}
			select {
			case frames <- frame{raw, nil}:
			case <-conCtx.Done():
				return
			}
		}
	}()
	for {
		var f frame
		select {
		case f = <-frames:
		case <-conCtx.Done():
			return
		}
		if f.err != nil {
			return
		}
		_ = c.SetReadDeadline(time.Time{})
		if s.revoked(peer) {
			sess.Reject(ctx, "certificate revoked", errRevoked)
			_ = api.WriteFrame(c, api.Response{OK: false, Error: errRevoked})
			return
		}
		if !sess.Handle(conCtx, f.raw, reply) {
			return
		}
		_ = c.SetReadDeadline(s.Clock.Now().Add(s.IdleTimeout))
	}
}

// frame is one frame read off a connection, or why reading ended.
type frame struct {
	raw []byte
	err error
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
