package ctlservice

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
)

// Protocol of the console.
const (
	// SessionCookie holds the delegation token (HttpOnly, Secure, Strict).
	SessionCookie = "airctl_session"
	// RequestHeader must be "1" on every POST (forces a CORS preflight).
	RequestHeader = "X-AirCreach-Request"
	// ConfirmHeader carries the confirmation of a write: "<tier>:<op>"
	// (click for ordinary writes, hold for high-risk ones).
	ConfirmHeader = "X-AirCreach-Confirm"
	// Via is the channel every forwarded request names.
	Via = "web"
	// MaxBody bounds a request body.
	MaxBody = 1 << 20
)

var requestIDRe = regexp.MustCompile(`\(request ([A-Za-z0-9-]+)\)$`)

// Caller is a daemon connection.
type Caller interface {
	CallAs(env apiclient.Envelope, op api.Op, params any, out any) error
	Close() error
}

// Server is the CTL service's HTTP handler. It stores nothing: the
// delegation token lives in the browser's cookie and in the daemon.
type Server struct {
	AllowedHosts []string
	Dial         func() (Caller, error)
}

// ServeHTTP routes requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	if !slices.Contains(s.AllowedHosts, r.Host) {
		fail(w, http.StatusForbidden, "wrong host", "")
		return
	}
	if s.oidcRoute(w, r) {
		return
	}
	if r.Method == http.MethodPost && (r.Header.Get(RequestHeader) != "1" || r.Header.Get("Content-Type") != "application/json") {
		fail(w, http.StatusForbidden, "missing request header", "")
		return
	}
	switch {
	case r.URL.Path == "/api/login" && r.Method == http.MethodPost:
		s.login(w, r)
	case r.URL.Path == "/api/logout" && r.Method == http.MethodPost:
		s.logout(w, r)
	case r.URL.Path == "/api/session" && r.Method == http.MethodGet:
		s.forward(w, r, api.OpIdentityWhoami, json.RawMessage("{}"))
	case strings.HasPrefix(r.URL.Path, "/api/op/") && r.Method == http.MethodPost:
		op := api.Op(strings.TrimPrefix(r.URL.Path, "/api/op/"))
		spec, ok := api.Ops[op]
		if !ok || spec.Stream || op == api.OpIdentityLogin || op == api.OpIdentityLogout || op == api.OpIdentityOIDCToken {
			fail(w, http.StatusNotFound, "unknown operation", "")
			return
		}
		body, ok := readBody(w, r)
		if ok {
			s.forward(w, r, op, body)
		}
	default:
		fail(w, http.StatusNotFound, "not found", "")
	}
}

func readBody(w http.ResponseWriter, r *http.Request) (json.RawMessage, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil || len(body) > MaxBody || !json.Valid(body) {
		fail(w, http.StatusBadRequest, "bad request body", "")
		return nil, false
	}
	return body, true
}

// login asks the daemon to check the password and issue a delegation
// token, and sets it as the session cookie.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var res api.LoginResult
	if err := s.call(apiclient.Envelope{Via: Via}, api.OpIdentityLogin, body, &res); err != nil {
		status, msg, rid := mapError(err)
		fail(w, status, msg, rid)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: res.Token, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, Expires: time.Unix(res.ExpiresAt, 0)})
	writeResult(w, map[string]any{"user": res.User, "expires_at": res.ExpiresAt})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(SessionCookie)
	if err == nil {
		_ = s.call(apiclient.Envelope{Via: Via}, api.OpIdentityLogout, api.LogoutParams{Token: c.Value}, nil)
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	writeResult(w, map[string]any{})
}

// forward sends one operation for the signed-in account (session cookie)
// or the holder of an OIDC access token (Authorization: Bearer).
func (s *Server) forward(w http.ResponseWriter, r *http.Request, op api.Op, params json.RawMessage) {
	token, via := credential(r)
	if token == "" {
		fail(w, http.StatusUnauthorized, "not signed in", "")
		return
	}
	var out json.RawMessage
	env := apiclient.Envelope{Token: token, Via: via, Confirm: r.Header.Get(ConfirmHeader)}
	if err := s.call(env, op, params, &out); err != nil {
		status, msg, rid := mapError(err)
		fail(w, status, msg, rid)
		return
	}
	writeResult(w, out)
}

func (s *Server) call(env apiclient.Envelope, op api.Op, params, out any) error {
	c, err := s.Dial()
	if err != nil {
		return err
	}
	defer c.Close()
	return c.CallAs(env, op, params, out)
}

// statuses maps API codes to HTTP statuses (the one place it happens).
var statuses = map[api.Code]int{
	api.CodeInvalid: http.StatusBadRequest, api.CodeDenied: http.StatusForbidden, api.CodeNotFound: http.StatusNotFound,
	api.CodeConflict: http.StatusConflict, api.CodeUnsafe: http.StatusUnprocessableEntity, api.CodeUnsupported: http.StatusNotImplemented,
	api.CodeUnit: http.StatusBadGateway, api.CodeExec: http.StatusBadGateway, api.CodeInternal: http.StatusInternalServerError,
}

// mapError turns a daemon error into status, message and request id.
// Internal errors show only the request id (details stay in the journal).
func mapError(err error) (int, string, string) {
	var un *apiclient.UnavailableError
	if errors.As(err, &un) {
		return http.StatusServiceUnavailable, "daemon unavailable", ""
	}
	rid := ""
	if m := requestIDRe.FindStringSubmatch(err.Error()); m != nil {
		rid = m[1]
	}
	var ae *api.Error
	if !errors.As(err, &ae) || ae.Code == api.CodeInternal {
		return http.StatusInternalServerError, string(api.CodeInternal), rid
	}
	status, ok := statuses[ae.Code]
	if !ok {
		status = http.StatusInternalServerError
	}
	return status, string(ae.Code) + ": " + ae.Message, rid
}

func writeResult(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"result": v})
}

func fail(w http.ResponseWriter, status int, msg, rid string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]map[string]string{"error": {"message": msg, "request_id": rid}})
}
