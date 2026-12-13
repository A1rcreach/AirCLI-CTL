package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

// Protocol of the console.
const (
	// SessionCookie holds the session token (HttpOnly, Secure, Strict).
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

// Bearer resolves a session or OIDC access token into its account's
// caller on a channel (identity.Module.Bearer).
type Bearer func(ctx context.Context, token, delegate, via string) (module.Caller, error)

// Server is the CTL service's HTTP handler: it resolves the session
// cookie or Bearer token to an account and hands each operation to the
// control plane's dispatcher, which authorizes it and runs it or forwards
// it to the daemon.
type Server struct {
	AllowedHosts []string
	Dispatch     Dispatch
	Bearer       Bearer
	NewID        func() string
	// Challenge answers an ACME HTTP-01 token of an order in progress
	// (control/app/cert.Challenges.Answer); nil answers none.
	Challenge func(token string) (string, bool)
}

// ACMEChallengePrefix is the only path the gateway forwards from port 80.
const ACMEChallengePrefix = "/.well-known/acme-challenge/"

// ServeHTTP routes requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	if token, ok := strings.CutPrefix(r.URL.Path, ACMEChallengePrefix); ok {
		s.acmeChallenge(w, r, token)
		return
	}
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

// anonymous is the caller of the entry operations (login, OIDC
// discovery and token): no account yet, only the channel.
func anonymous() module.Caller { return module.Caller{Via: Via} }

// login checks the password (identity.login) and sets the session token
// as the cookie.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var res api.LoginResult
	if err := s.call(r.Context(), anonymous(), api.OpIdentityLogin, body, "", &res); err != nil {
		status, msg, rid := mapError(err)
		fail(w, status, msg, rid)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: res.Token, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, Expires: time.Unix(res.ExpiresAt, 0)})
	writeResult(w, map[string]any{"user": res.User, "expires_at": res.ExpiresAt})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookie); err == nil {
		p, _ := json.Marshal(api.LogoutParams{Token: c.Value})
		_ = s.call(r.Context(), anonymous(), api.OpIdentityLogout, p, "", nil)
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	writeResult(w, map[string]any{})
}

// forward runs one operation for the signed-in account (session cookie)
// or the holder of an OIDC access token (Authorization: Bearer).
func (s *Server) forward(w http.ResponseWriter, r *http.Request, op api.Op, params json.RawMessage) {
	token, via := credential(r)
	if token == "" {
		fail(w, http.StatusUnauthorized, "not signed in", "")
		return
	}
	caller, err := s.Bearer(r.Context(), token, did.CTLService, via)
	if err != nil {
		status, msg, rid := mapError(err)
		fail(w, status, msg, rid)
		return
	}
	var out json.RawMessage
	if err := s.call(r.Context(), caller, op, params, r.Header.Get(ConfirmHeader), &out); err != nil {
		status, msg, rid := mapError(err)
		fail(w, status, msg, rid)
		return
	}
	writeResult(w, out)
}

// call dispatches one request and decodes its result into out.
func (s *Server) call(ctx context.Context, caller module.Caller, op api.Op, params json.RawMessage, confirm string, out any) error {
	var last api.Response
	s.Dispatch(ctx, caller, s.NewID(), api.Request{ID: "1", Op: op, Params: params, Confirm: confirm}, func(r api.Response) bool {
		last = r
		return true
	})
	if last.Error != nil {
		if last.RequestID != "" {
			return fmt.Errorf("%w (request %s)", last.Error, last.RequestID)
		}
		return last.Error
	}
	if out == nil || len(last.Result) == 0 {
		return nil
	}
	return json.Unmarshal(last.Result, out)
}

// statuses maps API codes to HTTP statuses (the one place it happens).
var statuses = map[api.Code]int{
	api.CodeInvalid: http.StatusBadRequest, api.CodeDenied: http.StatusForbidden, api.CodeNotFound: http.StatusNotFound,
	api.CodeConflict: http.StatusConflict, api.CodeUnsafe: http.StatusUnprocessableEntity, api.CodeUnsupported: http.StatusNotImplemented, api.CodeNotInstalled: http.StatusConflict, api.CodeUnavailable: http.StatusServiceUnavailable, api.CodeInterrupted: http.StatusInternalServerError,
	api.CodeUnit: http.StatusBadGateway, api.CodeExec: http.StatusBadGateway, api.CodeInternal: http.StatusInternalServerError,
}

// mapError turns an error into status, message and request id.
// Internal errors show only the request id (details stay in the journal).
func mapError(err error) (int, string, string) {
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

// acmeChallenge answers the ACME server's HTTP-01 validation for any
// host (it asks with the site's name): the key authorization of a token
// in progress, 404 for anything else. No session, no other interface.
func (s *Server) acmeChallenge(w http.ResponseWriter, r *http.Request, token string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead || token == "" || strings.Contains(token, "/") || s.Challenge == nil {
		fail(w, http.StatusNotFound, "not found", "")
		return
	}
	ka, ok := s.Challenge(token)
	if !ok {
		fail(w, http.StatusNotFound, "not found", "")
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(ka))
}
