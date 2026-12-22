package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/contract"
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
	// ContractHeader carries the fingerprint of the API contract the
	// console was built against (internal/contract): a signed-in request
	// for another contract is refused (409, AIR-CONTRACT).
	ContractHeader = "X-AirCreach-Contract"
	// NodeHeader optionally targets a remote node ID over its Hub->Spoke tunnel.
	NodeHeader = "X-AirCreach-Node"
	// Via is the channel every forwarded request names.
	Via = "web"
	// MaxBody bounds a request body.
	MaxBody = 1 << 20
)

var requestIDRe = regexp.MustCompile(`\(request ([A-Za-z0-9-]+)\)$`)

// Bearer resolves a session or OIDC access token into its account's
// caller on a channel (identity.Module.Bearer).
type Bearer func(ctx context.Context, token, delegate, via string) (module.Caller, error)

// SessionRouter routes interactive session streams (StreamSession 0x04)
// to remote Spokes.
type SessionRouter interface {
	IsLocal(nodeID string) bool
	OpenSession(ctx context.Context, nodeID string, req api.Request) (net.Conn, error)
}

// Server is the control service's HTTP handler: it resolves the session
// cookie or Bearer token to an account and hands each operation to the
// control plane's dispatcher, which authorizes it and runs it or forwards
// it to the host agent.
type Server struct {
	AllowedHosts []string
	Dispatch     Dispatch
	Bearer       Bearer
	NewID        func() string
	// KeepAlive is how often an idle event stream sends a comment and a
	// session channel a ping (DefaultKeepAlive when 0).
	KeepAlive time.Duration
	// OpenWait bounds the wait for a session channel's request
	// (SessionOpenWait when 0).
	OpenWait time.Duration
	// Revision is the current authorization revision (authz.Policy.Revision).
	Revision func(ctx context.Context) (int64, error)
	// SSO handles isolated business-plane SSO and gateway forward-auth.
	SSO SSOService
	// Metrics exposes Prometheus metrics for node telemetry.
	Metrics MetricsSource
	// NodeRouter forwards interactive sessions to remote Spokes.
	NodeRouter SessionRouter
	// Challenge answers an ACME HTTP-01 token of an order in progress
	// (control/app/cert.Challenges.Answer); nil answers none.
	Challenge func(token string) (string, bool)
	// Site is the web console's files (webui.Site); nil serves none.
	Site fs.FS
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
		s.fail(w, r, http.StatusForbidden, api.CodeDenied, api.Detail("err.detail.http.wrong_host"), "")
		return
	}
	if s.ssoRoute(w, r) || s.telemetryStreamRoute(w, r) {
		return
	}
	if r.Method == http.MethodPost {
		ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.Header.Get(RequestHeader) != "1" || err != nil || ct != "application/json" {
			s.fail(w, r, http.StatusForbidden, api.CodeDenied, api.Detail("err.detail.http.missing_request_header"), "")
			return
		}
	}
	switch {
	case r.URL.Path == "/api/login" && r.Method == http.MethodPost:
		s.login(w, r)
	case r.URL.Path == "/api/logout" && r.Method == http.MethodPost:
		s.logout(w, r)
	case r.URL.Path == "/api/contract" && r.Method == http.MethodGet:
		s.contract(w, r)
	case r.URL.Path == EventsPath && r.Method == http.MethodGet:
		s.events(w, r)
	case r.URL.Path == api.SessionChannelPath && r.Method == http.MethodGet:
		s.sessionChannel(w, r)
	case r.URL.Path == "/api/session" && r.Method == http.MethodGet:
		s.forward(w, r, api.OpIdentityWhoami, json.RawMessage("{}"))
	case strings.HasPrefix(r.URL.Path, "/api/op/") && r.Method == http.MethodPost:
		op := api.Op(strings.TrimPrefix(r.URL.Path, "/api/op/"))
		spec, ok := api.Ops[op]
		if !ok || spec.Stream || op == api.OpIdentityLogin || op == api.OpIdentityLogout || op == api.OpNodeJoin {
			s.fail(w, r, http.StatusNotFound, api.CodeNotFound, api.Detail("err.detail.http.unknown_http_op"), "")
			return
		}
		body, ok := s.readBody(w, r)
		if ok {
			s.forward(w, r, op, body)
		}
	case strings.HasPrefix(r.URL.Path, "/api/"):
		s.fail(w, r, http.StatusNotFound, api.CodeNotFound, api.Detail("err.detail.http.unknown_http_op"), "")
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		s.static(w, r)
	default:
		s.fail(w, r, http.StatusNotFound, api.CodeNotFound, api.Detail("err.detail.http.unknown_http_op"), "")
	}
}

// Contract is GET /api/contract: the API contract this build speaks
// (internal/contract) and its fingerprint, which needs no sign-in.
type Contract struct {
	Fingerprint string          `json:"fingerprint"`
	Contract    json.RawMessage `json:"contract"`
}

// contractETag is the entity tag of GET /api/contract: the fingerprint,
// a content hash of the contract, so it changes exactly when the answer
// does.
var contractETag = strconv.Quote(contract.Fingerprint)

// contractBody is the answer of GET /api/contract, encoded once. Its
// authz_revision is 0: the contract is the same for everyone, signed in
// or not, and a cached copy must not carry a stale revision.
var contractBody = func() []byte {
	b, _ := json.Marshal(map[string]any{"result": Contract{Fingerprint: contract.Fingerprint, Contract: contract.JSON}, "authz_revision": 0})
	return append(b, '\n')
}()

// contract answers GET /api/contract, revalidated by its fingerprint:
// ETag is the fingerprint and Cache-Control no-cache, so a browser keeps
// the answer and asks again with If-None-Match, which a matching build
// answers 304 without a body.
func (s *Server) contract(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-cache")
	h.Set("ETag", contractETag)
	if etagMatch(r.Header.Get("If-None-Match"), contractETag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", "application/json")
	_, _ = w.Write(contractBody)
}

// etagMatch reports whether an If-None-Match header names tag (weak
// comparison, RFC 9110 13.1.2).
func etagMatch(header, tag string) bool {
	for _, t := range strings.Split(header, ",") {
		t = strings.TrimPrefix(strings.TrimSpace(t), "W/")
		if t == "*" || t == tag {
			return true
		}
	}
	return false
}

func (s *Server) readBody(w http.ResponseWriter, r *http.Request) (json.RawMessage, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil || len(body) > MaxBody || !json.Valid(body) {
		s.fail(w, r, http.StatusBadRequest, api.CodeInvalid, api.Detail("err.detail.http.bad_body"), "")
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
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var res api.LoginResult
	if err := s.call(r.Context(), anonymous(), api.OpIdentityLogin, body, nil, &res); err != nil {
		status, code, msg, rid := mapError(err)
		s.fail(w, r, status, code, msg, rid)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: res.Token, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, Expires: time.Unix(res.ExpiresAt, 0)})
	s.result(w, r, map[string]any{"account": res.Account, "expires_at": res.ExpiresAt})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookie); err == nil {
		p, _ := json.Marshal(api.LogoutParams{Token: c.Value})
		_ = s.call(r.Context(), anonymous(), api.OpIdentityLogout, p, nil, nil)
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	s.result(w, r, map[string]any{})
}

func credential(r *http.Request) (string, string) {
	if c, err := r.Cookie(SessionCookie); err == nil && c.Value != "" {
		return c.Value, "web"
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		if tok := strings.TrimSpace(auth[7:]); tok != "" {
			return tok, "token"
		}
	}
	return "", ""
}

// caller resolves the request's session cookie or scoped API token
// (Authorization: Bearer) into its account; on false the refusal was
// written.
func (s *Server) caller(w http.ResponseWriter, r *http.Request) (module.Caller, bool) {
	token, via := credential(r)
	if token == "" {
		s.fail(w, r, http.StatusUnauthorized, api.CodeDenied, api.Detail("err.detail.http.not_signed_in"), "")
		return module.Caller{}, false
	}
	caller, err := s.Bearer(r.Context(), token, did.CTLService, via)
	if err != nil {
		status, code, msg, rid := mapError(err)
		if status == http.StatusForbidden {
			// an expired, signed out or revoked token: sign in again
			status = http.StatusUnauthorized
		}
		s.fail(w, r, status, code, msg, rid)
		return module.Caller{}, false
	}
	return caller, true
}

// forward runs one operation for the signed-in account (session cookie)
// or the holder of an OIDC access token (Authorization: Bearer).
func (s *Server) forward(w http.ResponseWriter, r *http.Request, op api.Op, params json.RawMessage) {
	caller, ok := s.caller(w, r)
	if !ok {
		return
	}
	var out json.RawMessage
	if err := s.call(r.Context(), caller, op, params, r.Header, &out); err != nil {
		status, code, msg, rid := mapError(err)
		s.fail(w, r, status, code, msg, rid)
		return
	}
	s.result(w, r, out)
}

// call dispatches one request, with the confirmation and the contract
// fingerprint of the console's headers h (nil for the entry forms), and
// decodes its result into out.
func (s *Server) call(ctx context.Context, caller module.Caller, op api.Op, params json.RawMessage, h http.Header, out any) error {
	var last api.Response
	req := api.Request{ID: "1", Op: op, Params: params, Confirm: h.Get(ConfirmHeader), Contract: h.Get(ContractHeader), NodeID: h.Get(NodeHeader)}
	s.Dispatch(ctx, caller, s.NewID(), req, func(r api.Response) bool {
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
	api.CodeConflict: http.StatusConflict, api.CodeContract: http.StatusConflict, api.CodeSafetyCheck: http.StatusUnprocessableEntity, api.CodeUnsupported: http.StatusNotImplemented, api.CodeUnavailable: http.StatusServiceUnavailable, api.CodeInterrupted: http.StatusInternalServerError,
	api.CodeServiceFailed: http.StatusBadGateway, api.CodeCommandFailed: http.StatusBadGateway, api.CodeInternal: http.StatusInternalServerError,
}

// mapError turns an error (an API error or a fault kind) into status,
// code, user text and request id.
// Internal errors carry err.detail.internal (the diagnostic stays in the journal).
func mapError(err error) (int, api.Code, api.Text, string) {
	rid := ""
	if m := requestIDRe.FindStringSubmatch(err.Error()); m != nil {
		rid = m[1]
	}
	ae := module.APIError(err)
	if ae.Code == api.CodeInternal {
		return http.StatusInternalServerError, api.CodeInternal, api.DetailOf(api.CodeInternal), rid
	}
	status, ok := statuses[ae.Code]
	if !ok {
		status = http.StatusInternalServerError
	}
	text := ae.Text
	if text.Key == "" {
		text = api.DetailOf(ae.Code)
	}
	return status, ae.Code, text, rid
}

// revision is the authorization revision every envelope carries: the
// client refetches its permission facts when it grows (0 when it cannot
// be read).
func (s *Server) revision(r *http.Request) int64 {
	if s.Revision == nil {
		return 0
	}
	n, err := s.Revision(r.Context())
	if err != nil {
		return 0
	}
	return n
}

// result writes a success envelope.
func (s *Server) result(w http.ResponseWriter, r *http.Request, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"result": v, "authz_revision": s.revision(r)})
}

// fail writes an error envelope: the stable code (api.Codes; a client
// branches on it, never on the text), the catalog text and the request id.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, code api.Code, text api.Text, rid string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": string(code), "text": text, "request_id": rid}, "authz_revision": s.revision(r)})
}

// acmeChallenge answers the ACME server's HTTP-01 validation for any
// host (it asks with the site's name): the key authorization of a token
// in progress, 404 for anything else. No session, no other interface.
func (s *Server) acmeChallenge(w http.ResponseWriter, r *http.Request, token string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead || token == "" || strings.Contains(token, "/") || s.Challenge == nil {
		s.fail(w, r, http.StatusNotFound, api.CodeNotFound, api.DetailOf(api.CodeNotFound), "")
		return
	}
	ka, ok := s.Challenge(token)
	if !ok {
		s.fail(w, r, http.StatusNotFound, api.CodeNotFound, api.DetailOf(api.CodeNotFound), "")
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(ka))
}
