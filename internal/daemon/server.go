package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
)

// Resolver turns kernel credentials into a principal (names, groups, admin).
type Resolver func(ctx context.Context, uid, gid uint32, pid int32) (authz.Principal, error)

// Server dispatches API requests.
type Server struct {
	Store    ports.Store
	Handlers kit.Handlers
	Resolve  Resolver
	Log      *slog.Logger
	Now      func() time.Time

	// IdleTimeout closes idle connections; MaxPerUID bounds connections per uid.
	IdleTimeout time.Duration
	MaxPerUID   int

	writeMu sync.Mutex // serializes write use cases
	connMu  sync.Mutex
	perUID  map[uint32]int
	wg      sync.WaitGroup
}

// SelfCheck verifies handler/rule/op tables agree.
func (s *Server) SelfCheck() error {
	h := map[api.Op]bool{}
	for op := range s.Handlers {
		h[op] = true
	}
	return authz.SelfCheck(h)
}

// Serve accepts connections until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, l *net.UnixListener) error {
	if s.IdleTimeout == 0 {
		s.IdleTimeout = 60 * time.Second
	}
	if s.MaxPerUID == 0 {
		s.MaxPerUID = 16
	}
	if s.Now == nil {
		s.Now = time.Now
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
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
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
	s.connMu.Lock()
	if s.perUID[peer.UID] >= s.MaxPerUID {
		s.connMu.Unlock()
		_ = api.WriteFrame(c, api.Response{OK: false, Error: api.Errorf(api.CodeDenied, "too many connections")})
		return
	}
	s.perUID[peer.UID]++
	s.connMu.Unlock()
	defer func() { s.connMu.Lock(); s.perUID[peer.UID]--; s.connMu.Unlock() }()

	principal, err := s.Resolve(ctx, peer.UID, peer.GID, peer.PID)
	if err != nil {
		s.Log.Error("resolve peer", "uid", peer.UID, "err", err)
		s.audit(ctx, authz.Principal{UID: peer.UID, GID: peer.GID, PID: peer.PID, User: "?"}, "", nil, "invalid", err.Error(), api.AsError(err), "")
		_ = api.WriteFrame(c, api.Response{OK: false, Error: api.Errorf(api.CodeDenied, "unknown caller")})
		return
	}
	for {
		_ = c.SetReadDeadline(time.Now().Add(s.IdleTimeout))
		raw, err := api.ReadFrame(c)
		if err != nil {
			if !errors.Is(err, io.EOF) && !isTimeout(err) {
				s.audit(ctx, principal, "", nil, "invalid", "bad frame", api.AsError(err), "")
			}
			return
		}
		_ = c.SetReadDeadline(time.Time{})
		if !s.dispatch(ctx, c, principal, raw) {
			return
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// dispatch handles one request; it returns false when the connection must close.
func (s *Server) dispatch(ctx context.Context, c *net.UnixConn, p authz.Principal, raw []byte) bool {
	var req api.Request
	if err := api.DecodeStrict(raw, &req); err != nil {
		s.audit(ctx, p, "", raw, "invalid", "bad envelope", api.AsError(err), "")
		_ = api.WriteFrame(c, api.Response{OK: false, Error: api.AsError(err)})
		return false
	}
	reply := func(r api.Response) bool {
		r.ID = req.ID
		return api.WriteFrame(c, r) == nil
	}
	if req.V != api.Version {
		e := api.Errorf(api.CodeInvalid, "unsupported protocol version %d", req.V)
		s.audit(ctx, p, req.Op, raw, "invalid", "version", e, "")
		return reply(api.Response{Error: e})
	}
	spec, ok := api.Ops[req.Op]
	h := s.Handlers[req.Op]
	if !ok || h == nil {
		e := api.Errorf(api.CodeInvalid, "unknown operation %q", req.Op)
		s.audit(ctx, p, req.Op, raw, "invalid", "unknown op", e, "")
		return reply(api.Response{Error: e})
	}
	params := spec.New()
	if err := api.DecodeStrict(req.Params, params); err != nil {
		s.audit(ctx, p, req.Op, raw, "invalid", "bad params", api.AsError(err), "")
		return reply(api.Response{Error: api.AsError(err)})
	}
	d := authz.Check(req.Op, p, params)
	if !d.Allow {
		e := api.Errorf(api.CodeDenied, "%s: %s", req.Op, d.Reason)
		s.audit(ctx, p, req.Op, raw, "deny", d.Reason, e, "")
		return reply(api.Response{Error: e})
	}
	call := &kit.Call{Ctx: ctx, P: p, Params: params}
	alive := true
	if spec.Stream {
		call.Emit = func(v any) error {
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if !reply(api.Response{OK: true, Result: b, More: true}) {
				alive = false
				return errors.New("client gone")
			}
			return nil
		}
	}
	if spec.Write {
		s.writeMu.Lock()
	}
	res, err := s.safeCall(h, call)
	if spec.Write {
		s.writeMu.Unlock()
	}
	if err != nil {
		e := api.AsError(kit.Map(err))
		decision := "allow"
		if e.Code == api.CodeDenied {
			decision = "deny"
		}
		s.audit(ctx, p, req.Op, raw, decision, d.Reason, e, call.OpID)
		return reply(api.Response{Error: e}) && alive
	}
	s.audit(ctx, p, req.Op, raw, "allow", d.Reason, nil, call.OpID)
	b, err := json.Marshal(res)
	if err != nil {
		return reply(api.Response{Error: api.Errorf(api.CodeInternal, "encode: %v", err)})
	}
	return reply(api.Response{OK: true, Result: b}) && alive
}

func (s *Server) safeCall(h kit.Handler, c *kit.Call) (res any, err error) {
	defer func() {
		if r := recover(); r != nil {
			s.Log.Error("handler panic", "panic", r)
			err = api.Errorf(api.CodeInternal, "internal error")
		}
	}()
	return h(c)
}

func (s *Server) audit(ctx context.Context, p authz.Principal, op api.Op, raw []byte, decision, reason string, e *api.Error, opID string) {
	sum := sha256.Sum256(raw)
	entry := audit.Entry{
		TS: s.Now().Unix(), UID: p.UID, PID: p.PID, User: p.User, Op: string(op),
		Request: hex.EncodeToString(sum[:]), Decision: decision, Reason: reason,
		Outcome: "ok", OpID: opID,
	}
	if e != nil {
		entry.Outcome = "error"
		entry.Code = string(e.Code)
		if len(e.Message) > 300 {
			entry.Reason = reason + ": " + e.Message[:300]
		} else {
			entry.Reason = reason + ": " + e.Message
		}
	}
	if err := s.Store.Write(context.WithoutCancel(ctx), func(tx ports.Tx) error {
		_, err := tx.AppendAudit(entry)
		return err
	}); err != nil {
		s.Log.Error("AUDIT WRITE FAILED", "err", err, "op", op, "uid", p.UID)
	}
}
