package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/websocket"
)

// Timings of the web session channel.
const (
	// SessionOpenWait bounds the wait for the session's request after
	// the upgrade.
	SessionOpenWait = 10 * time.Second
	// SessionWriteWait bounds one message to the console: a console that
	// stops reading for longer is dropped, which ends its session
	// (client).
	SessionWriteWait = 10 * time.Second
)

// Close reasons of the session channel: catalog keys a console renders.
const (
	ReasonSessionOpenTimeout = "reason.session.open_timeout"
	ReasonSessionSignedOut   = "reason.session.signed_out"
)

// violationReasons are the close reasons of a console's protocol
// violations, by close code.
var violationReasons = map[int]string{
	websocket.CloseProtocol:    "reason.session.protocol",
	websocket.CloseUnsupported: "reason.session.binary",
	websocket.CloseInvalidData: "reason.session.not_utf8",
	websocket.CloseTooBig:      "reason.session.too_big",
}

// errOpenTimeout is a channel whose request did not come in time.
var errOpenTimeout = errors.New("no session request in time")

// sessionChannel serves GET api.SessionChannelPath: the web transport of
// a session operation (api.Spec.Session), the same session the CLI
// connections carry. The upgrade needs the console's own origin and a
// signed-in account (cookie, or Bearer); the first message is the
// session's request (its confirm and contract in the message: a browser
// websocket sends no headers of its own), dispatched like any request
// (authorization, critical confirmation, audit intent = open, result =
// close); later messages are its session.input frames, each checked
// against the sign-in still being valid. Responses go out one message
// each; the channel closes (1000) after the final one.
func (s *Server) sessionChannel(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		s.fail(w, r, http.StatusForbidden, api.CodeDenied, api.Detail("err.detail.http.bad_origin"), "")
		return
	}
	caller, ok := s.caller(w, r)
	if !ok {
		return
	}
	token, via := credential(r)
	c, err := websocket.Accept(w, r, websocket.Options{Protocol: api.SessionProtocol, Limit: api.SessionMessageMax, WriteTimeout: SessionWriteWait, Reasons: violationReasons})
	if err != nil {
		var he *websocket.HandshakeError
		if errors.As(err, &he) {
			s.fail(w, r, http.StatusBadRequest, api.CodeInvalid, api.Detail("err.detail.http.bad_handshake"), "")
		}
		return
	}
	defer c.Close(websocket.CloseNormal, "")
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	in := receive(ctx, c)
	signedIn := func() bool {
		if _, err := s.Bearer(ctx, token, did.CTLService, via); err != nil {
			_ = c.Close(websocket.ClosePolicy, ReasonSessionSignedOut)
			return false
		}
		return true
	}
	go s.keepAlive(ctx, c, signedIn)
	wait := s.OpenWait
	if wait <= 0 {
		wait = SessionOpenWait
	}
	open := time.NewTimer(wait)
	first, err := in.next(ctx, open.C)
	open.Stop()
	if err != nil {
		if errors.Is(err, errOpenTimeout) {
			_ = c.Close(websocket.ClosePolicy, ReasonSessionOpenTimeout)
		}
		return
	}
	reply := func(resp api.Response) bool {
		b, _ := json.Marshal(resp)
		return c.Write(b) == nil
	}
	var req api.Request
	if err := api.DecodeStrict(first, &req); err != nil {
		reply(api.Response{Error: api.AsError(err)})
		_ = c.Close(websocket.CloseNormal, "")
		return
	}
	if refusal := channelRefusal(req); refusal != nil {
		reply(api.Response{ID: req.ID, Error: refusal})
		_ = c.Close(websocket.CloseNormal, "")
		return
	}
	if req.NodeID != "" && s.NodeRouter != nil && !s.NodeRouter.IsLocal(req.NodeID) {
		s.bridgeRemoteSession(ctx, c, in, signedIn, req, reply)
		_ = c.Close(websocket.CloseNormal, "")
		return
	}
	rctx := module.WithInbound(ctx, func() ([]byte, error) {
		m, err := in.next(ctx, nil)
		if err != nil {
			return nil, err
		}
		if !signedIn() {
			return nil, errors.New("the sign-in ended")
		}
		return m, nil
	})
	s.Dispatch(rctx, caller, s.NewID(), req, reply)
	_ = c.Close(websocket.CloseNormal, "")
}

func (s *Server) bridgeRemoteSession(ctx context.Context, c *websocket.Conn, in *inbox, signedIn func() bool, req api.Request, reply func(api.Response) bool) {
	fwd := api.Request{ID: req.ID, Op: req.Op, Params: req.Params}
	st, err := s.NodeRouter.OpenSession(ctx, req.NodeID, fwd)
	if err != nil {
		reply(api.Response{ID: req.ID, Error: api.AsError(err)})
		return
	}
	defer st.Close()

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Forward WebSocket inbound frames -> Spoke StreamSession.
	go func() {
		defer cancel()
		for {
			m, err := in.next(sctx, nil)
			if err != nil {
				return
			}
			if !signedIn() {
				return
			}
			var inReq api.Request
			if err := api.DecodeStrict(m, &inReq); err != nil {
				return
			}
			if api.WriteFrame(st, inReq) != nil {
				return
			}
		}
	}()

	// Forward Spoke StreamSession responses -> WebSocket client.
	for {
		raw, err := api.ReadFrame(st)
		if err != nil {
			return
		}
		var resp api.Response
		if err := json.Unmarshal(raw, &resp); err != nil {
			return
		}
		if !reply(resp) || !resp.More {
			return
		}
	}
}

// channelRefusal refuses a first message the channel does not carry: an
// envelope field only the control service sends, or an operation that is
// not a session (session.input goes on, to be refused and audited as
// outside a session).
func channelRefusal(req api.Request) *api.Error {
	if req.Token != "" || req.Via != "" || req.Acting != nil {
		return api.ErrorText(api.CodeInvalid, api.Detail("err.detail.identity.session_channel_fields"), "the session channel takes no token, channel or acting account")
	}
	if req.Op != api.OpSessionInput && !api.Ops[req.Op].Session {
		return api.ErrorText(api.CodeInvalid, api.Detail("err.detail.identity.session_channel_op", "op", fmt.Sprint(req.Op)), fmt.Sprintf("the session channel carries session operations only, not %q", req.Op))
	}
	return nil
}

// sameOrigin reports whether the upgrade comes from the console's own
// origin (https on the request's host): a page elsewhere cannot open a
// session with the account's cookie.
func sameOrigin(r *http.Request) bool {
	u, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && u.Scheme == "https" && u.Host == r.Host && u.Path == "" && u.User == nil
}

// keepAlive pings the console every KeepAlive and checks that the
// sign-in is still valid (signedIn closes the channel when it is not),
// until ctx ends.
func (s *Server) keepAlive(ctx context.Context, c *websocket.Conn, signedIn func() bool) {
	every := s.KeepAlive
	if every <= 0 {
		every = DefaultKeepAlive
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !signedIn() || c.Ping() != nil {
				return
			}
		}
	}
}

// inbox is the channel's one reader: messages wait unbuffered until the
// session takes them, so a console typing faster than the session
// relays is held back by its own connection.
type inbox struct {
	msgs chan []byte
	done chan struct{}
	err  error
}

func receive(ctx context.Context, c *websocket.Conn) *inbox {
	b := &inbox{msgs: make(chan []byte), done: make(chan struct{})}
	go func() {
		defer close(b.done)
		for {
			m, err := c.Read(ctx)
			if err != nil {
				b.err = err
				return
			}
			select {
			case b.msgs <- m:
			case <-ctx.Done():
				b.err = ctx.Err()
				return
			}
		}
	}()
	return b
}

// next is the next message; wait (nil: none) ends the wait with
// errOpenTimeout.
func (b *inbox) next(ctx context.Context, wait <-chan time.Time) ([]byte, error) {
	select {
	case m := <-b.msgs:
		return m, nil
	case <-b.done:
		return nil, b.err
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-wait:
		return nil, errOpenTimeout
	}
}
