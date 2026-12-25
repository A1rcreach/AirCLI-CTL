package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/websocket"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wait"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wsdial"
)

const opExec = api.Op("service.ext.docker.exec")

// channelHeaders are a console's upgrade headers (its origin, its
// cookie, the subprotocol); overrides replace or ("" value) drop one.
func channelHeaders(overrides map[string]string) http.Header {
	h := http.Header{}
	for k, v := range map[string]string{"Host": "ctl.example", "Origin": "https://ctl.example", "Cookie": SessionCookie + "=t", "Sec-WebSocket-Protocol": api.SessionProtocol} {
		h.Set(k, v)
	}
	for k, v := range overrides {
		if v == "" {
			h.Del(k)
		} else {
			h.Set(k, v)
		}
	}
	return h
}

// channelServer serves s; dial opens its session channel.
func channelServer(t *testing.T, s *Server) func(overrides map[string]string) (*wsdial.Conn, *http.Response, []byte) {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return func(overrides map[string]string) (*wsdial.Conn, *http.Response, []byte) {
		t.Helper()
		c, resp, body, err := wsdial.Dial(srv.URL+api.SessionChannelPath, channelHeaders(overrides))
		if err != nil {
			t.Fatal(err)
		}
		if c != nil {
			t.Cleanup(func() { c.Close() })
		}
		return c, resp, body
	}
}

// The upgrade is refused over HTTP, before any dispatch: another origin
// (or none, or plain http), no sign-in, no subprotocol.
func TestSessionChannelRefusedBeforeUpgrade(t *testing.T) {
	var calls atomic.Int32
	s := &Server{AllowedHosts: []string{"ctl.example"}, Bearer: bearer, NewID: func() string { return "r1" },
		Dispatch: func(context.Context, module.Caller, string, api.Request, func(api.Response) bool) { calls.Add(1) }}
	dial := channelServer(t, s)
	for name, tc := range map[string]struct {
		h      map[string]string
		status int
		code   string
	}{
		"other origin":  {map[string]string{"Origin": "https://evil.example"}, 403, "AIR-DENIED"},
		"no origin":     {map[string]string{"Origin": ""}, 403, "AIR-DENIED"},
		"plain http":    {map[string]string{"Origin": "http://ctl.example"}, 403, "AIR-DENIED"},
		"not signed in": {map[string]string{"Cookie": ""}, 401, "AIR-DENIED"},
		"subprotocol":   {map[string]string{"Sec-WebSocket-Protocol": "chat"}, 400, "AIR-INVALID"},
		"wrong host":    {map[string]string{"Host": "other.example", "Origin": "https://other.example"}, 403, "AIR-DENIED"},
	} {
		c, resp, body := dial(tc.h)
		var env struct {
			Error struct{ Code string } `json:"error"`
		}
		_ = json.Unmarshal(body, &env)
		if c != nil || resp.StatusCode != tc.status || env.Error.Code != tc.code {
			t.Fatalf("%s: %d %s", name, resp.StatusCode, body)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("a refused upgrade dispatched %d requests", calls.Load())
	}
}

// fakeSession is a session operation's dispatch: it reads input frames
// off the channel (module.InboundOf) and echoes each as a streamed
// response, ending on eof or when the input fails.
type fakeSession struct {
	mu      sync.Mutex
	reqs    []api.Request
	callers []module.Caller
	recvErr error
}

func (f *fakeSession) dispatch(ctx context.Context, c module.Caller, _ string, req api.Request, send func(api.Response) bool) {
	f.mu.Lock()
	f.reqs, f.callers = append(f.reqs, req), append(f.callers, c)
	f.mu.Unlock()
	if req.Op == api.OpSessionInput {
		send(api.Response{ID: req.ID, Error: api.ErrorText(api.CodeDenied, api.Detail("err.detail.identity.outside_session", "op", ""), "outside a session")})
		return
	}
	next := module.InboundOf(ctx)
	if next == nil {
		send(api.Response{ID: req.ID, Error: api.ErrorText(api.CodeInvalid, api.Detail("err.detail.http.no_inbound"), "no inbound")})
		return
	}
	for {
		raw, err := next()
		var in api.SessionInput
		if err == nil {
			in, err = api.ReadSessionInput(raw)
		}
		if err != nil {
			f.mu.Lock()
			f.recvErr = err
			f.mu.Unlock()
			b, _ := json.Marshal(api.ExecFrame{Ended: api.SessionClient})
			send(api.Response{ID: req.ID, OK: true, Result: b})
			return
		}
		if in.EOF {
			b, _ := json.Marshal(api.ExecFrame{Ended: api.SessionExited})
			send(api.Response{ID: req.ID, OK: true, Result: b})
			return
		}
		b, _ := json.Marshal(api.ExecFrame{Data: in.Data, BytesIn: int64(in.Rows*1000 + in.Cols)})
		if !send(api.Response{ID: req.ID, OK: true, More: true, Result: b}) {
			return
		}
	}
}

func execRequest() api.Request {
	p, _ := json.Marshal(api.ExecParams{Name: "web", Cmd: []string{"sh"}, TTY: true})
	return api.Request{ID: "1", Op: opExec, Params: p, Confirm: api.ConfirmCritical.Token(opExec), Contract: "fp1"}
}

// A session on the channel: the first message is the request, dispatched
// with its confirm and contract for the cookie's account on the web
// channel; input frames reach the session in order (a resize too); each
// response is one message; after the final one the channel closes 1000.
func TestSessionChannelSession(t *testing.T) {
	f := &fakeSession{}
	s := &Server{AllowedHosts: []string{"ctl.example"}, Bearer: bearer, NewID: func() string { return "r1" }, Dispatch: f.dispatch}
	c, _, _ := channelServer(t, s)(nil)
	if c == nil || c.Protocol != api.SessionProtocol {
		t.Fatal("no channel")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(c.Send(execRequest()))
	must(c.Send(api.SessionInputFrame("1", api.SessionInput{Data: []byte("ls\n")})))
	must(c.Send(api.SessionInputFrame("1", api.SessionInput{Rows: 40, Cols: 120})))
	must(c.Send(api.SessionInputFrame("1", api.SessionInput{EOF: true})))
	var frames []api.ExecFrame
	for {
		var r api.Response
		must(c.Message(&r))
		var e api.ExecFrame
		_ = json.Unmarshal(r.Result, &e)
		frames = append(frames, e)
		if !r.More {
			break
		}
	}
	if len(frames) != 3 || string(frames[0].Data) != "ls\n" || frames[1].BytesIn != 40120 || frames[2].Ended != api.SessionExited {
		t.Fatalf("frames %+v", frames)
	}
	if code, reason, err := c.Closed(); err != nil || code != websocket.CloseNormal || reason != "" {
		t.Fatalf("close %d %q %v", code, reason, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) != 1 || f.reqs[0].Confirm != "critical:"+string(opExec) || f.reqs[0].Contract != "fp1" || f.callers[0].User != "acct:t" || f.callers[0].Via != Via || f.callers[0].Delegate == "" {
		t.Fatalf("dispatched %+v as %+v", f.reqs, f.callers)
	}
}

// The first message must be a session request: an operation that is not
// a session, or one carrying a field only the control service sends, is
// refused on the channel (AIR-INVALID, close 1000) without a dispatch;
// session.input goes to the dispatcher, which refuses it as outside a
// session; a message that is no request is AIR-INVALID.
func TestSessionChannelFirstMessage(t *testing.T) {
	f := &fakeSession{}
	s := &Server{AllowedHosts: []string{"ctl.example"}, Bearer: bearer, NewID: func() string { return "r1" }, Dispatch: f.dispatch}
	dial := channelServer(t, s)
	status := api.Request{ID: "2", Op: api.Op("service.status"), Params: json.RawMessage(`{"name":"web"}`)}
	token := execRequest()
	token.Token = "x"
	acting := execRequest()
	acting.Acting = &api.Acting{Account: "root"}
	for name, req := range map[string]any{"not a session": status, "token": token, "acting": acting, "not a request": map[string]int{"op": 1}} {
		c, _, _ := dial(nil)
		if err := c.Send(req); err != nil {
			t.Fatal(err)
		}
		var r api.Response
		if err := c.Message(&r); err != nil || r.Error == nil || r.Error.Code != api.CodeInvalid {
			t.Fatalf("%s: %+v %v", name, r, err)
		}
		if code, _, _ := c.Closed(); code != websocket.CloseNormal {
			t.Fatalf("%s: close %d", name, code)
		}
	}
	c, _, _ := dial(nil)
	_ = c.Send(api.SessionInputFrame("1", api.SessionInput{Data: []byte("rm -rf /\n")}))
	var r api.Response
	if err := c.Message(&r); err != nil || r.Error == nil || r.Error.Code != api.CodeDenied {
		t.Fatalf("session.input first: %+v %v", r, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) != 1 || f.reqs[0].Op != api.OpSessionInput {
		t.Fatalf("dispatched %+v", f.reqs)
	}
}

// Every input frame and every keep-alive tick check the sign-in: once
// the token is no longer valid the channel closes 1008 with
// reason.session.signed_out and the session's input fails.
func TestSessionChannelSignedOut(t *testing.T) {
	f := &fakeSession{}
	var valid atomic.Bool
	valid.Store(true)
	check := func(ctx context.Context, token, delegate, via string) (module.Caller, error) {
		if !valid.Load() {
			return module.Caller{}, api.ErrorText(api.CodeDenied, api.Detail("err.detail.identity.session_invalid"), "the session is not valid")
		}
		return bearer(ctx, token, delegate, via)
	}
	s := &Server{AllowedHosts: []string{"ctl.example"}, Bearer: check, NewID: func() string { return "r1" }, Dispatch: f.dispatch, KeepAlive: time.Hour}
	dial := channelServer(t, s)
	c, _, _ := dial(nil)
	_ = c.Send(execRequest())
	_ = c.Send(api.SessionInputFrame("1", api.SessionInput{Data: []byte("a")}))
	var r api.Response
	if err := c.Message(&r); err != nil || !r.More {
		t.Fatalf("first frame %+v %v", r, err)
	}
	valid.Store(false)
	_ = c.Send(api.SessionInputFrame("1", api.SessionInput{Data: []byte("b")}))
	if code, reason, err := c.Closed(); err != nil || code != websocket.ClosePolicy || reason != ReasonSessionSignedOut {
		t.Fatalf("close %d %q %v", code, reason, err)
	}
	waitFor(t, func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.recvErr != nil })

	// the keep-alive tick notices too, with no input at all (fresh server:
	// KeepAlive must not be mutated after the first serve)
	valid.Store(true)
	s2 := &Server{AllowedHosts: []string{"ctl.example"}, Bearer: check, NewID: func() string { return "r1" }, Dispatch: f.dispatch, KeepAlive: 20 * time.Millisecond}
	dial2 := channelServer(t, s2)
	c, _, _ = dial2(nil)
	_ = c.Send(execRequest())
	// Real-clock wait (> 2× KeepAlive=20ms) proving an idle session stays open while the bearer stays valid.
	time.Sleep(50 * time.Millisecond)
	valid.Store(false)
	if code, reason, err := c.Closed(); err != nil || code != websocket.ClosePolicy || reason != ReasonSessionSignedOut {
		t.Fatalf("idle close %d %q %v", code, reason, err)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	wait.Eventually(t, "condition", ok)
}

// Bounds: no request within OpenWait closes 1008
// (reason.session.open_timeout); a message over api.SessionMessageMax
// closes 1009 (reason.session.too_big), a binary one 1003.
func TestSessionChannelBounds(t *testing.T) {
	f := &fakeSession{}
	s := &Server{AllowedHosts: []string{"ctl.example"}, Bearer: bearer, NewID: func() string { return "r1" }, Dispatch: f.dispatch, OpenWait: 50 * time.Millisecond}
	dial := channelServer(t, s)
	c, _, _ := dial(nil)
	if code, reason, err := c.Closed(); err != nil || code != websocket.ClosePolicy || reason != ReasonSessionOpenTimeout {
		t.Fatalf("open timeout %d %q %v", code, reason, err)
	}
	c, _, _ = dial(nil)
	_ = c.Send(execRequest())
	_ = c.SendText([]byte(strings.Repeat("x", api.SessionMessageMax+1)))
	if code, reason, err := c.Closed(); err != nil || code != websocket.CloseTooBig || reason != "reason.session.too_big" {
		t.Fatalf("too big %d %q %v", code, reason, err)
	}
	c, _, _ = dial(nil)
	_ = c.SendBinary([]byte{1})
	if code, reason, err := c.Closed(); err != nil || code != websocket.CloseUnsupported || reason != "reason.session.binary" {
		t.Fatalf("binary %d %q %v", code, reason, err)
	}
}

type stubSessions struct {
	mu     sync.Mutex
	enter  int
	end    int
	gotEnd string
	done   chan struct{}
}

func (s *stubSessions) Enter(sessionID string) (leave func()) {
	s.mu.Lock()
	s.enter++
	s.mu.Unlock()
	return func() {}
}

func (s *stubSessions) End(_ context.Context, sessionID string) error {
	s.mu.Lock()
	s.end++
	s.gotEnd = sessionID
	s.mu.Unlock()
	close(s.done)
	return nil
}

func TestSessionChannelDisconnectInvokesRevokeHook(t *testing.T) {
	stub := &stubSessions{done: make(chan struct{})}
	s := &Server{
		AllowedHosts: []string{"ctl.example"},
		Bearer:       bearer,
		NewID:        func() string { return "sess-disconnect-1" },
		Dispatch: func(_ context.Context, _ module.Caller, _ string, req api.Request, reply func(api.Response) bool) {
			reply(api.Response{ID: req.ID, OK: true})
		},
		Sessions: stub,
	}
	c, _, _ := channelServer(t, s)(map[string]string{NodeHeader: "node-7"})
	if c == nil {
		t.Fatal("no channel")
	}
	if err := c.Send(execRequest()); err != nil {
		t.Fatalf("send: %v", err)
	}
	var resp api.Response
	if err := c.Message(&resp); err != nil {
		t.Fatalf("message: %v", err)
	}
	_, _, _ = c.Closed()

	select {
	case <-stub.done:
	case <-time.After(3 * time.Second):
		t.Fatal("Sessions.End was not invoked on session channel close")
	}
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if stub.enter != 1 || stub.end != 1 || stub.gotEnd != "sess-disconnect-1" {
		t.Fatalf("session lifecycle mismatch: enter=%d end=%d sess=%q", stub.enter, stub.end, stub.gotEnd)
	}
}
