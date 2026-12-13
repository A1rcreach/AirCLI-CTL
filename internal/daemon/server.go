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
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

// MaxDelegate bounds the CTL service account's connections in total.
const MaxDelegate = 16

// Server is the socket transport: it accepts connections, reads kernel
// peer credentials, frames requests and hands each to the dispatcher.
// It makes no authorization decision and writes no audit itself.
type Server struct {
	Dispatcher *dispatch.Dispatcher
	Log        *slog.Logger
	Clock      clock.Clock

	// IdleTimeout closes idle connections; MaxPerUID bounds connections
	// per uid. The CTL service's connections (all web users share its
	// uid) have their own bound, MaxDelegate.
	IdleTimeout time.Duration
	MaxPerUID   int

	connMu sync.Mutex
	perUID map[uint32]int
	wg     sync.WaitGroup
}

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
	go func() { <-ctx.Done(); l.Close() }()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				s.wg.Wait()
				return nil
			}
			if isTimeout(err) {
				continue
			}
			return err
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				// a panic in one connection never takes the daemon down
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
		_ = api.WriteFrame(c, api.Response{OK: false, Error: api.Errorf(api.CodeDenied, "connection not admitted")})
		return
	}
	// served on what admission returned (TLS for a mutual TLS link)
	defer conn.Close()
	c = conn
	sess, err := s.Dispatcher.Open(ctx, peer)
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
		_ = api.WriteFrame(c, api.Response{OK: false, Error: api.Errorf(api.CodeDenied, "too many connections")})
		return
	}
	s.perUID[peer.UID]++
	s.connMu.Unlock()
	defer func() { s.connMu.Lock(); s.perUID[peer.UID]--; s.connMu.Unlock() }()
	reply := func(r api.Response) bool { return api.WriteFrame(c, r) == nil }
	for {
		_ = c.SetReadDeadline(s.Clock.Now().Add(s.IdleTimeout))
		raw, err := api.ReadFrame(c)
		if err != nil {
			if !errors.Is(err, io.EOF) && !isTimeout(err) {
				s.Dispatcher.Reject(ctx, sess, "bad frame", err)
			}
			return
		}
		_ = c.SetReadDeadline(time.Time{})
		if !s.Dispatcher.Handle(ctx, sess, raw, reply) {
			return
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
