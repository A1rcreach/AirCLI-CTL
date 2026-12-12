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
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Server is the socket transport: it accepts connections, reads kernel
// peer credentials, frames requests and hands each to the dispatcher.
// It makes no authorization decision and writes no audit itself.
type Server struct {
	Dispatcher *dispatch.Dispatcher
	Log        *slog.Logger
	Clock      port.Clock

	// IdleTimeout closes idle connections; MaxPerUID bounds connections
	// per uid; MaxDelegate bounds the delegate account's connections (all
	// web users share its uid, so it gets its own limit).
	IdleTimeout time.Duration
	MaxPerUID   int
	MaxDelegate int

	connMu sync.Mutex
	perUID map[uint32]int
	wg     sync.WaitGroup
}

// Serve accepts connections until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, l *net.UnixListener) error {
	if s.IdleTimeout == 0 {
		s.IdleTimeout = 60 * time.Second
	}
	if s.MaxPerUID == 0 {
		s.MaxPerUID = 16
	}
	if s.MaxDelegate == 0 {
		s.MaxDelegate = 64
	}
	s.perUID = map[uint32]int{}
	go func() { <-ctx.Done(); l.Close() }()
	for {
		c, err := l.AcceptUnix()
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
			s.handleConn(ctx, c)
		}()
	}
}

func (s *Server) handleConn(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	peer, err := PeerCred(c)
	if err != nil {
		s.Log.Error("peercred", "err", err)
		return
	}
	sess, err := s.Dispatcher.Open(ctx, peer)
	if err != nil {
		_ = api.WriteFrame(c, api.Response{OK: false, Error: api.AsError(err)})
		return
	}
	limit := s.MaxPerUID
	if sess.Delegate() {
		limit = s.MaxDelegate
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
