package e2e_test

import (
	"encoding/json"
	"fmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wait"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/contract"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/websocket"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wsdial"
)

// webHost is the console's host in the web session tests.
const webHost = "ctl.test"

// webEntry serves the world's control plane over HTTP (the console's
// entry) and returns its URL.
func webEntry(t *testing.T, w *world.World) string {
	t.Helper()
	var n atomic.Int64
	srv := httptest.NewServer(&ctlserver.Server{AllowedHosts: []string{webHost}, Dispatch: w.CTL.Dispatcher.Dispatch, Bearer: w.CTL.Identity.Bearer,
		Revision: w.CTL.Dispatcher.PDP.Revision, NewID: func() string { return fmt.Sprintf("web-%d", n.Add(1)) }})
	t.Cleanup(srv.Close)
	return srv.URL
}

// openChannel opens the session channel with token's cookie ("" = none):
// the connection, or the refusal's status and envelope code.
func openChannel(t *testing.T, base, token string) (*wsdial.Conn, int, string) {
	t.Helper()
	h := http.Header{}
	h.Set("Host", webHost)
	h.Set("Origin", "https://"+webHost)
	h.Set("Sec-WebSocket-Protocol", api.SessionProtocol)
	if token != "" {
		h.Set("Cookie", ctlserver.SessionCookie+"="+token)
	}
	c, resp, body, err := wsdial.Dial(base+api.SessionChannelPath, h)
	if err != nil {
		t.Fatal(err)
	}
	if c == nil {
		var env struct {
			Error api.Error `json:"error"`
		}
		_ = json.Unmarshal(body, &env)
		return nil, resp.StatusCode, string(env.Error.Code)
	}
	t.Cleanup(func() { c.Close() })
	return c, http.StatusSwitchingProtocols, ""
}

// webExec is the session request a console sends first.
func webExec(p api.ExecParams) api.Request {
	raw, _ := json.Marshal(p)
	return api.Request{ID: "1", Op: opExec, Params: raw, Confirm: api.ConfirmCritical.Token(opExec), Contract: contract.Fingerprint}
}

// response reads the next response off the channel.
func response(t *testing.T, c *wsdial.Conn) api.Response {
	t.Helper()
	var r api.Response
	if err := c.Message(&r); err != nil {
		t.Fatal(err)
	}
	return r
}

// refused sends req first and expects the refusal code, then close 1000.
func refused(t *testing.T, c *wsdial.Conn, req api.Request, code api.Code) {
	t.Helper()
	if err := c.Send(req); err != nil {
		t.Fatal(err)
	}
	if r := response(t, c); r.Error == nil || r.Error.Code != code {
		t.Fatalf("%s: %+v (want %s)", req.Op, r, code)
	}
	if cc, _, err := c.Closed(); err != nil || cc != websocket.CloseNormal {
		t.Fatalf("close %d %v", cc, err)
	}
}

// An exec session over the web session channel is the same session as on
// the CLI: an administrator's runs (container first, input echoed, exit
// code at the end, close 1000) and is audited the same way (intent opens,
// result closes with the summary, no content). Refused: no sign-in or an
// invalid token (401 before the upgrade), a member even with
// service.restart (AIR-DENIED), a missing confirmation (AIR-INVALID), an
// old contract (AIR-CONTRACT), input outside a session (AIR-DENIED,
// audited outside-session), and another account's input sent for a
// running session: it is outside a session on its own channel and never
// reaches the running one; POST /api/op carries no session.input either.
func TestWebExecSession(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.StartDocker(dockerState(), fakedocker.Options{})
	adoptContainer(t, w, "web")
	w.Permit("bob", "service.restart")
	w.Account("dave", "admin", "")
	const pw = "a long enough password"
	for _, u := range []string{"alice", "bob", "dave"} {
		w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: u, Password: pw}, nil)
	}
	alice, _ := login(t, w, "alice", pw)
	bob, _ := login(t, w, "bob", pw)
	dave, _ := login(t, w, "dave", pw)
	base := webEntry(t, w)

	// before the upgrade
	if c, st, code := openChannel(t, base, ""); c != nil || st != 401 || code != string(api.CodeDenied) {
		t.Fatalf("no sign-in: %d %s", st, code)
	}
	if c, st, code := openChannel(t, base, "not-a-token"); c != nil || st != 401 || code != string(api.CodeDenied) {
		t.Fatalf("bad token: %d %s", st, code)
	}

	// an administrator's session
	c, _, _ := openChannel(t, base, alice)
	for _, m := range []any{webExec(api.ExecParams{Name: "web", Cmd: []string{"sh"}}),
		api.SessionInputFrame("1", api.SessionInput{Data: []byte("hello\n")}), api.SessionInputFrame("1", api.SessionInput{EOF: true})} {
		if err := c.Send(m); err != nil {
			t.Fatal(err)
		}
	}
	var frames []api.ExecFrame
	var fin api.ExecFrame
	for {
		r := response(t, c)
		if r.Error != nil {
			t.Fatalf("session: %v", r.Error)
		}
		var f api.ExecFrame
		_ = json.Unmarshal(r.Result, &f)
		if !r.More {
			fin = f
			break
		}
		frames = append(frames, f)
	}
	if len(frames) < 2 || frames[0].Container != fakedocker.ID("web") || string(frames[1].Data) != "hello\n" ||
		fin.Ended != api.SessionExited || fin.Exit == nil || *fin.Exit != 0 || fin.BytesIn != 6 {
		t.Fatalf("frames %+v final %+v", frames, fin)
	}
	if cc, _, err := c.Closed(); err != nil || cc != websocket.CloseNormal {
		t.Fatalf("close %d %v", cc, err)
	}
	if res := closed(w); len(res) != 1 || !strings.Contains(res[0], "ended exited, exit 0, in 6 B, out 6 B") || strings.Contains(res[0], "hello") {
		t.Fatalf("session close %q", res)
	}
	if runs := w.Docker.ExecRuns(); len(runs) != 1 {
		t.Fatalf("engine exec runs %d", len(runs))
	}

	// refusals on the channel
	c, _, _ = openChannel(t, base, bob)
	refused(t, c, webExec(api.ExecParams{Name: "web", Cmd: []string{"sh"}}), api.CodeDenied)
	noConfirm := webExec(api.ExecParams{Name: "web", Cmd: []string{"sh"}})
	noConfirm.Confirm = ""
	c, _, _ = openChannel(t, base, alice)
	refused(t, c, noConfirm, api.CodeInvalid)
	old := webExec(api.ExecParams{Name: "web", Cmd: []string{"sh"}})
	old.Contract = "0000"
	c, _, _ = openChannel(t, base, alice)
	refused(t, c, old, api.CodeContract)
	c, _, _ = openChannel(t, base, alice)
	refused(t, c, api.SessionInputFrame("1", api.SessionInput{Data: []byte("rm -rf /\n")}), api.CodeDenied)
	if got := ctlRecords(w, string(api.OpSessionInput), "intent"); len(got) != 1 || !strings.HasPrefix(got[0], "deny|outside-session|") {
		t.Fatalf("outside-session audit %q", got)
	}
	if runs := w.Docker.ExecRuns(); len(runs) != 1 {
		t.Fatalf("a refused session reached the engine: %d runs", len(runs))
	}

	// another account cannot write into a running session
	c, _, _ = openChannel(t, base, alice)
	_ = c.Send(webExec(api.ExecParams{Name: "web", Cmd: []string{"sh"}}))
	if r := response(t, c); r.Error != nil || !r.More {
		t.Fatalf("session open: %+v", r)
	}
	for _, tok := range []string{dave, bob} {
		other, _, _ := openChannel(t, base, tok)
		refused(t, other, api.SessionInputFrame("1", api.SessionInput{Data: []byte("intruder\n")}), api.CodeDenied)
	}
	req, _ := http.NewRequest(http.MethodPost, base+"/api/op/"+string(api.OpSessionInput), strings.NewReader(`{"data":"aW50cnVkZXIK"}`))
	req.Host = webHost
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ctlserver.RequestHeader, "1")
	req.Header.Set(ctlserver.ContractHeader, contract.Fingerprint)
	req.Header.Set("Cookie", ctlserver.SessionCookie+"="+dave)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("POST session.input: %d", resp.StatusCode)
	}
	_ = c.Send(api.SessionInputFrame("1", api.SessionInput{Data: []byte("mine\n")}))
	_ = c.Send(api.SessionInputFrame("1", api.SessionInput{EOF: true}))
	var out strings.Builder
	for {
		r := response(t, c)
		var f api.ExecFrame
		_ = json.Unmarshal(r.Result, &f)
		if !r.More {
			fin = f
			break
		}
		out.Write(f.Data)
	}
	if out.String() != "mine\n" || fin.BytesIn != 5 {
		t.Fatalf("the running session saw %q (in %d B)", out.String(), fin.BytesIn)
	}
	if got := ctlRecords(w, string(api.OpSessionInput), "intent"); len(got) != 3 {
		t.Fatalf("outside-session audits %q", got)
	}
	if res := closed(w); len(res) != 2 {
		t.Fatalf("sessions closed %q", res)
	}

	// signing out ends the running session's channel
	c, _, _ = openChannel(t, base, alice)
	_ = c.Send(webExec(api.ExecParams{Name: "web", Cmd: []string{"sh"}}))
	if r := response(t, c); r.Error != nil || !r.More {
		t.Fatalf("session open: %+v", r)
	}
	lo, _ := http.NewRequest(http.MethodPost, base+"/api/logout", strings.NewReader("{}"))
	lo.Host = webHost
	lo.Header.Set("Content-Type", "application/json")
	lo.Header.Set(ctlserver.RequestHeader, "1")
	lo.Header.Set("Cookie", ctlserver.SessionCookie+"="+alice)
	if resp, err := http.DefaultClient.Do(lo); err != nil || resp.StatusCode != 200 {
		t.Fatalf("logout %v", err)
	}
	_ = c.Send(api.SessionInputFrame("1", api.SessionInput{Data: []byte("after\n")}))
	if cc, reason, err := c.Closed(); err != nil || cc != websocket.ClosePolicy || reason != ctlserver.ReasonSessionSignedOut {
		t.Fatalf("after sign-out: %d %q %v", cc, reason, err)
	}
	waitClosed(t, w, 3, "ended client")
}

// waitClosed waits for the n-th closed session with the summary part.
func waitClosed(t *testing.T, w *world.World, n int, part string) {
	t.Helper()
	wait.EventuallyWithin(t, "session closed", 10*time.Second, func() bool {
		res := closed(w)
		return len(res) == n && strings.Contains(res[n-1], part)
	})
}
