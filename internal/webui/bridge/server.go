package bridge

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
)

// Headers of the bridge protocol.
const (
	// UserHeader is set by the gateway from Authelia's answer (Caddy
	// strips any value the client sent).
	UserHeader = "Remote-User"
	// RequestHeader must be "1" on every POST (forces a CORS preflight).
	RequestHeader = "X-AirCreach-Request"
	// ConfirmHeader carries the lightweight confirmation of a sensitive
	// op: the op name, typed or slid by the user.
	ConfirmHeader = "X-AirCreach-Confirm"
	// Via is the channel every forwarded request names.
	Via = "web"
	// MaxBody bounds a request body.
	MaxBody = 1 << 20
)

var userRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
var requestIDRe = regexp.MustCompile(`\(request ([A-Za-z0-9-]+)\)$`)

// Caller sends one delegated request to the daemon and returns its raw result.
type Caller interface {
	CallAs(env apiclient.Envelope, op api.Op, params any, out any) error
	Close() error
}

// Dialer opens a connection to the daemon (as the delegate account).
type Dialer func() (Caller, error)

// Socket dials the daemon socket.
func Socket(path string) Dialer {
	return func() (Caller, error) { return apiclient.Dial(path) }
}

// Server is the bridge's HTTP handler.
type Server struct {
	Transport    Transport
	AllowedHosts []string
	Dial         Dialer
}

// ServeHTTP checks host, gateway proof and login, then forwards.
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
	if err := s.Transport.Verify(r); err != nil {
		fail(w, http.StatusForbidden, err.Error(), "")
		return
	}
	users := r.Header.Values(UserHeader)
	if len(users) != 1 || !userRe.MatchString(users[0]) {
		fail(w, http.StatusUnauthorized, "not logged in", "")
		return
	}
	env := apiclient.Envelope{As: users[0], Via: Via}
	switch {
	case r.URL.Path == "/api/session" && r.Method == http.MethodGet:
		s.forward(w, env, api.OpIdentityWhoami, json.RawMessage("{}"))
	case strings.HasPrefix(r.URL.Path, "/api/op/") && r.Method == http.MethodPost:
		op := api.Op(strings.TrimPrefix(r.URL.Path, "/api/op/"))
		spec, ok := api.Ops[op]
		if !ok || spec.Stream {
			fail(w, http.StatusNotFound, "unknown operation", "")
			return
		}
		if r.Header.Get(RequestHeader) != "1" || r.Header.Get("Content-Type") != "application/json" {
			fail(w, http.StatusForbidden, "missing request header", "")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
		if err != nil || len(body) > MaxBody || !json.Valid(body) {
			fail(w, http.StatusBadRequest, "bad request body", "")
			return
		}
		env.Confirm = r.Header.Get(ConfirmHeader)
		s.forward(w, env, op, json.RawMessage(body))
	default:
		fail(w, http.StatusNotFound, "not found", "")
	}
}

func (s *Server) forward(w http.ResponseWriter, env apiclient.Envelope, op api.Op, params json.RawMessage) {
	c, err := s.Dial()
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "daemon unavailable", "")
		return
	}
	defer c.Close()
	var out json.RawMessage
	if err := c.CallAs(env, op, params, &out); err != nil {
		status, msg, rid := mapError(err)
		fail(w, status, msg, rid)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]json.RawMessage{"result": out})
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
	if !errors.As(err, &ae) {
		return http.StatusInternalServerError, "internal error", rid
	}
	status, ok := statuses[ae.Code]
	if !ok || ae.Code == api.CodeInternal {
		return http.StatusInternalServerError, string(api.CodeInternal), rid
	}
	return status, string(ae.Code) + ": " + ae.Message, rid
}

func fail(w http.ResponseWriter, status int, msg, rid string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]map[string]string{"error": {"message": msg, "request_id": rid}})
}
