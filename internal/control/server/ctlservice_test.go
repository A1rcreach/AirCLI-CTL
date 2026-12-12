package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
)

type sent struct {
	token, via, confirm string
	op                  api.Op
	params              string
}

// fakeDaemon records the requests the server dispatches and answers like
// the control plane would.
type fakeDaemon struct {
	calls []sent
	err   *api.Error
}

func (d *fakeDaemon) dispatch(_ context.Context, c module.Caller, _ string, req api.Request, send func(api.Response) bool) {
	d.calls = append(d.calls, sent{strings.TrimPrefix(c.User, "acct:"), c.Via, req.Confirm, req.Op, string(req.Params)})
	if d.err != nil {
		send(api.Response{ID: req.ID, Error: d.err})
		return
	}
	var res any = map[string]string{"user": "alice"}
	if req.Op == api.OpIdentityLogin {
		res = api.LoginResult{User: "alice", Token: "tok-1", ExpiresAt: 2000000000}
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
	w = do(s, http.MethodPost, "/api/op/secret.delete", `{"name":"x"}`, map[string]string{"Cookie": SessionCookie + "=tok-1", ConfirmHeader: "hold:secret.delete"})
	if w.Code != 200 {
		t.Fatalf("op %d %s", w.Code, w.Body)
	}
	c := d.calls[1]
	if c.op != api.OpSecretDelete || c.token != "tok-1" || c.confirm != "hold:secret.delete" || c.via != Via || c.params != `{"name":"x"}` {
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
		{"no session", http.MethodPost, "/api/op/user.list", nil, "", 401},
		{"wrong host", http.MethodGet, "/api/session", ok, "evil.example", 403},
		{"no request header", http.MethodPost, "/api/op/user.list", map[string]string{"Cookie": ok["Cookie"], RequestHeader: ""}, "", 403},
		{"form content type", http.MethodPost, "/api/op/user.list", map[string]string{"Cookie": ok["Cookie"], "Content-Type": "text/plain"}, "", 403},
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
	d.err = &api.Error{Code: api.CodeInternal, Message: "disk path /var/secret (request id-9)"}
	w := do(s, http.MethodGet, "/api/session", "", map[string]string{"Cookie": SessionCookie + "=t"})
	if w.Code != 500 || strings.Contains(w.Body.String(), "disk") || !strings.Contains(w.Body.String(), "id-9") {
		t.Errorf("internal: %d %s", w.Code, w.Body)
	}
	d.err = &api.Error{Code: api.CodeDenied, Message: "confirmation required"}
	if w := do(s, http.MethodGet, "/api/session", "", map[string]string{"Cookie": SessionCookie + "=t"}); w.Code != 403 {
		t.Errorf("denied: %d", w.Code)
	}
	d.err = &api.Error{Code: api.CodeUnavailable, Message: "the daemon is unavailable: dial"}
	if w := do(s, http.MethodGet, "/api/session", "", map[string]string{"Cookie": SessionCookie + "=t"}); w.Code != 503 {
		t.Errorf("unavailable: %d", w.Code)
	}
}

// The shared-secret link presents the current key version and its proof
// (hex) in its first frame, and the next version after a reload.
func TestSharedSecretLinkPresentsProof(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	secret := []byte("0123456789abcdef0123456789abcdef")
	path := t.TempDir() + "/link.key"
	uid, gid := os.Getuid(), os.Getgid()
	if err := keyring.Write(path, keyring.Key{Version: 4, Secret: secret}, uid, gid, 0o640); err != nil {
		t.Fatal(err)
	}
	got := make(chan api.LinkHello, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- api.LinkHello{}
			return
		}
		defer c.Close()
		raw, _ := api.ReadFrame(c)
		var h api.LinkHello
		_ = api.DecodeStrict(raw, &h)
		got <- h
	}()
	open := func(p string) (*keyring.Ring, error) {
		return keyring.Open(p, keyring.Policy{UID: uint32(uid), GID: int64(gid), Mode: 0o640}, func() time.Time { return time.Unix(0, 0) })
	}
	link, err := NewLink(LinkConfig{Mode: ModeTCP, Addr: l.Addr().String(), Trust: TrustSharedSecret, KeyFile: path}, open)
	if err != nil {
		t.Fatal(err)
	}
	c, err := link.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if h := <-got; h.Version != 4 || h.Proof != hex.EncodeToString(secret) {
		t.Errorf("hello version %d, proof matches %v", h.Version, h.Proof == hex.EncodeToString(secret))
	}
	_ = os.Chmod(path, 0o644)
	if _, err := NewLink(LinkConfig{Mode: ModeTCP, KeyFile: path}, open); err == nil {
		t.Error("a world-readable key file was accepted")
	}
	if l, _ := NewLink(LinkConfig{Mode: ModeUnix, Socket: "/run/airctl/api.sock"}, nil); l == nil {
		t.Error("unix link")
	}
}
