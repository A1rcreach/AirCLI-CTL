// Package webui is the local notification page behind `airctl ui`. It
// runs unprivileged as the caller, listens on 127.0.0.1 only, and admits
// a browser once through a one-time token exchanged for an HttpOnly,
// SameSite=Strict session cookie. Every action is translated into a
// notify.* request sent to the daemon as the caller, so authorization
// stays with the daemon's single policy entry.
package webui

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/i18n"
)

//go:embed static/index.html static/app.js
var static embed.FS

// Caller sends one request to the daemon.
type Caller interface {
	Call(op api.Op, params any, out any) error
	Close() error
}

// Socket returns a dialer for the daemon socket.
func Socket(path string) func() (Caller, error) {
	return func() (Caller, error) { return apiclient.Dial(path) }
}

const (
	cookieName = "airctl_ui"
	csrfHeader = "X-Airctl-UI"
)

// Server is one page session.
type Server struct {
	Dial func() (Caller, error)

	tokens Tokens

	mu      sync.Mutex
	token   string // one-time; "" once used
	session string
	host    string // expected Host header (127.0.0.1:port)
}

// Tokens mints the one-time link and the session cookie (port.IDs in
// the composition root; webui does not build random values itself).
type Tokens interface{ Token() string }

// Listen checks the address is 127.0.0.1 (any port; 0 = random) and
// listens there.
func Listen(addr string) (net.Listener, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, fmt.Errorf("listen address %q: want 127.0.0.1:PORT", addr)
	}
	if ap.Addr() != netip.MustParseAddr("127.0.0.1") {
		return nil, fmt.Errorf("listen address %q refused: the page only listens on 127.0.0.1 (use ssh -L for remote access)", addr)
	}
	return net.Listen("tcp", ap.String())
}

// New prepares a server for a listener and returns it with the one-time
// login URL to print.
func New(l net.Listener, tokens Tokens, dial func() (Caller, error)) (*Server, string) {
	s := &Server{Dial: dial, tokens: tokens, token: tokens.Token(), host: l.Addr().String()}
	return s, "http://" + s.host + "/login?t=" + s.token
}

// ServeHTTP routes requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'")
	if r.Host != s.host {
		http.Error(w, "wrong host", http.StatusForbidden) // DNS rebinding
		return
	}
	if r.URL.Path == "/login" {
		s.login(w, r)
		return
	}
	if !s.authed(r) {
		http.Error(w, "unauthorized: open the URL printed by airctl ui", http.StatusUnauthorized)
		return
	}
	switch {
	case r.URL.Path == "/" && r.Method == http.MethodGet:
		b, _ := static.ReadFile("static/index.html")
		h.Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
	case r.URL.Path == "/app.js" && r.Method == http.MethodGet:
		b, _ := static.ReadFile("static/app.js")
		h.Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write(b)
	case strings.HasPrefix(r.URL.Path, "/api/i18n/") && r.Method == http.MethodGet:
		// the shared message catalog (same embedded files as the CLI);
		// an unsupported locale gets the fallback catalog
		h.Set("Content-Type", "application/json")
		_, _ = w.Write(i18n.For(i18n.Resolve(strings.TrimPrefix(r.URL.Path, "/api/i18n/"))).JSON())
	case r.URL.Path == "/api/list" && r.Method == http.MethodGet:
		q := r.URL.Query()
		before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
		var out api.NotifyListResult
		s.call(w, api.OpNotifyList, api.NotifyListParams{UnreadOnly: q.Get("unread") == "1", Topic: q.Get("topic"),
			Severity: q.Get("severity"), BeforeID: before}, &out)
	case r.URL.Path == "/api/count" && r.Method == http.MethodGet:
		var out api.NotifyCountResult
		s.call(w, api.OpNotifyCount, api.Empty{}, &out)
	case (r.URL.Path == "/api/read" || r.URL.Path == "/api/unread") && r.Method == http.MethodPost:
		s.mark(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := r.URL.Query().Get("t")
	if s.token == "" || t == "" || subtle.ConstantTimeCompare([]byte(t), []byte(s.token)) != 1 {
		http.Error(w, "unauthorized: the login link is invalid or was already used", http.StatusUnauthorized)
		return
	}
	s.token = ""
	s.session = s.tokens.Token()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) authed(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	s.mu.Lock()
	defer s.mu.Unlock()
	return err == nil && s.session != "" && subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.session)) == 1
}

type markBody struct {
	IDs []int64 `json:"ids"`
	All bool    `json:"all"`
}

func (s *Server) mark(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(csrfHeader) != "1" || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "missing request header", http.StatusForbidden)
		return
	}
	var b markBody
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}
	var out api.NotifyMarkResult
	switch {
	case r.URL.Path == "/api/read" && b.All:
		s.call(w, api.OpNotifyReadAll, api.Empty{}, &out)
	case r.URL.Path == "/api/read":
		s.call(w, api.OpNotifyRead, api.NotifyIDsParams{IDs: b.IDs}, &out)
	default:
		s.call(w, api.OpNotifyUnread, api.NotifyIDsParams{IDs: b.IDs}, &out)
	}
}

// call forwards one request to the daemon and writes its JSON result.
func (s *Server) call(w http.ResponseWriter, op api.Op, params, out any) {
	c, err := s.Dial()
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	defer c.Close()
	if err := c.Call(op, params, out); err != nil {
		code := http.StatusBadGateway
		var ae *api.Error
		if errors.As(err, &ae) {
			code = http.StatusBadRequest
			if ae.Code == api.CodeDenied {
				code = http.StatusForbidden
			}
		}
		writeErr(w, code, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
