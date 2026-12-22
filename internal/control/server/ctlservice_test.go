package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/contract"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

type sent struct {
	token, via, confirm, contract string
	op                            api.Op
	params                        string
}

// fakeDaemon records the requests the server dispatches and answers like
// the control plane would.
type fakeDaemon struct {
	calls []sent
	err   *api.Error
}

func (d *fakeDaemon) dispatch(_ context.Context, c module.Caller, _ string, req api.Request, send func(api.Response) bool) {
	d.calls = append(d.calls, sent{strings.TrimPrefix(c.User, "acct:"), c.Via, req.Confirm, req.Contract, req.Op, string(req.Params)})
	if d.err != nil {
		send(api.Response{ID: req.ID, Error: d.err})
		return
	}
	var res any = map[string]string{"user": "alice"}
	if req.Op == api.OpIdentityLogin {
		res = api.LoginResult{Account: "alice", Token: "tok-1", ExpiresAt: 2000000000}
	}
	b, _ := json.Marshal(res)
	send(api.Response{ID: req.ID, OK: true, Result: b})
}

// bearer stands for identity.Bearer: the caller names its token.
func bearer(_ context.Context, token, delegate, via string) (module.Caller, error) {
	return module.Caller{User: "acct:" + token, Delegate: delegate, Via: via}, nil
}

func newServer() (*Server, *fakeDaemon) {
	d := &fakeDaemon{}
	return &Server{AllowedHosts: []string{"ctl.example"}, Dispatch: d.dispatch, Bearer: bearer, NewID: func() string { return "r1" }}, d
}

func do(s *Server, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://ctl.example"+path, strings.NewReader(body))
	r.Host = "ctl.example"
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(RequestHeader, "1")
	}
	for k, v := range hdr {
		if v == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, v)
		}
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestLoginSetsCookieAndForwardsToken(t *testing.T) {
	s, d := newServer()
	w := do(s, http.MethodPost, "/api/login", `{"user":"alice","password":"long enough password"}`, nil)
	if w.Code != 200 {
		t.Fatalf("login %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "tok-1") {
		t.Error("the token leaked into the body")
	}
	ck := w.Result().Cookies()
	if len(ck) != 1 || ck[0].Value != "tok-1" || !ck[0].HttpOnly || !ck[0].Secure || ck[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie %+v", ck)
	}
	if d.calls[0].op != api.OpIdentityLogin || d.calls[0].token != "" || d.calls[0].via != Via {
		t.Errorf("login call %+v", d.calls[0])
	}
	w = do(s, http.MethodPost, "/api/op/secret.delete", `{"name":"x"}`, map[string]string{"Cookie": SessionCookie + "=tok-1", ConfirmHeader: "critical:secret.delete", ContractHeader: "fp-1"})
	if w.Code != 200 {
		t.Fatalf("op %d %s", w.Code, w.Body)
	}
	c := d.calls[1]
	if c.op != api.OpSecretDelete || c.token != "tok-1" || c.confirm != "critical:secret.delete" || c.contract != "fp-1" || c.via != Via || c.params != `{"name":"x"}` {
		t.Errorf("forwarded %+v", c)
	}
	w = do(s, http.MethodPost, "/api/logout", "{}", map[string]string{"Cookie": SessionCookie + "=tok-1"})
	if w.Code != 200 || d.calls[2].op != api.OpIdentityLogout || !strings.Contains(d.calls[2].params, "tok-1") {
		t.Errorf("logout %d %+v", w.Code, d.calls[2])
	}
}

func TestRequestsRefusedBeforeTheDaemon(t *testing.T) {
	s, d := newServer()
	ok := map[string]string{"Cookie": SessionCookie + "=tok-1"}
	cases := []struct {
		name, method, path string
		hdr                map[string]string
		host               string
		want               int
	}{
		{"no session", http.MethodPost, "/api/op/host_user.list", nil, "", 401},
		{"wrong host", http.MethodGet, "/api/session", ok, "evil.example", 403},
		{"no request header", http.MethodPost, "/api/op/host_user.list", map[string]string{"Cookie": ok["Cookie"], RequestHeader: ""}, "", 403},
		{"form content type", http.MethodPost, "/api/op/host_user.list", map[string]string{"Cookie": ok["Cookie"], "Content-Type": "text/plain"}, "", 403},
		{"unknown op", http.MethodPost, "/api/op/nope", ok, "", 404},
		{"login through op", http.MethodPost, "/api/op/identity.login", ok, "", 404},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "https://ctl.example"+c.path, strings.NewReader("{}"))
		r.Host = "ctl.example"
		if c.host != "" {
			r.Host = c.host
		}
		if c.method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set(RequestHeader, "1")
		}
		for k, v := range c.hdr {
			if v == "" {
				r.Header.Del(k)
			} else {
				r.Header.Set(k, v)
			}
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
	}
	if len(d.calls) != 0 {
		t.Errorf("refused requests reached the dispatcher: %+v", d.calls)
	}
}

func TestErrorMapping(t *testing.T) {
	s, d := newServer()
	cookie := map[string]string{"Cookie": SessionCookie + "=t"}
	d.err = api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "disk path /var/secret (request id-9)")
	w := do(s, http.MethodGet, "/api/session", "", cookie)
	if w.Code != 500 || strings.Contains(w.Body.String(), "disk") || !strings.Contains(w.Body.String(), `"request_id":"id-9"`) || !strings.Contains(w.Body.String(), "err.detail.internal") {
		t.Errorf("internal: %d %s", w.Code, w.Body)
	}
	d.err = api.ErrorText(api.CodeDenied, api.Detail("err.detail.denied"), "confirmation required")
	if w := do(s, http.MethodGet, "/api/session", "", cookie); w.Code != 403 {
		t.Errorf("denied: %d", w.Code)
	}
	d.err = api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.http.host_unavailable"), "the host agent is unavailable: dial")
	if w := do(s, http.MethodGet, "/api/session", "", cookie); w.Code != 503 {
		t.Errorf("unavailable: %d", w.Code)
	}
}

// The link the configuration selects: api.sock for mode unix, mutual TLS
// for mode tcp, nothing for another mode.
func TestNewLink(t *testing.T) {
	if l, err := NewLink(ChannelConfig{Mode: ModeUnix, Socket: "/run/airctl/api.sock"}); err != nil || !l.Private() {
		t.Errorf("unix link: %v %v", l, err)
	}
	if l, err := NewLink(ChannelConfig{Mode: ModeTCP, Addr: "10.0.0.5:7443", CertFile: "/aircreach/.airctl/secrets/channels/link.pem"}); err != nil || l.Private() {
		t.Errorf("tcp link: %v %v", l, err)
	}
	if _, err := NewLink(ChannelConfig{Mode: "pipe"}); err == nil {
		t.Error("an unknown mode was accepted")
	}
}

// GET /api/contract answers the contract this build speaks and its
// fingerprint without a sign-in and without a dispatch.
func TestContractEndpoint(t *testing.T) {
	s, d := newServer()
	w := do(s, http.MethodGet, "/api/contract", "", nil)
	var env struct {
		Result Contract `json:"result"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &env) != nil {
		t.Fatalf("contract %d %s", w.Code, w.Body)
	}
	if env.Result.Fingerprint != contract.Fingerprint || !json.Valid(env.Result.Contract) || len(env.Result.Contract) < 1000 || len(d.calls) != 0 {
		t.Fatalf("contract answer %q (%d bytes, %d calls)", env.Result.Fingerprint, len(env.Result.Contract), len(d.calls))
	}
}
