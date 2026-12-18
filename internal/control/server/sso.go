package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	dsso "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/sso"
)

// SSOCookie holds the business-plane SSO session token, strictly isolated
// from the control-plane SessionCookie (airctl_session).
const SSOCookie = "airctl_sso_session"

// SSOService is the control-plane SSO use-case port needed by HTTP handlers.
type SSOService interface {
	Login(ctx context.Context, username, password string) (token string, acct dsso.Account, err error)
	Logout(ctx context.Context, token string) error
	IssueTicket(ctx context.Context, sessionToken string) (string, error)
	VerifyForwardAuth(ctx context.Context, sessionToken, ticketToken string, requiredGroups []string) (dsso.Ticket, error)
}

// ssoRoute handles /sso/* endpoints for business users and Caddy forward_auth.
func (s *Server) ssoRoute(w http.ResponseWriter, r *http.Request) bool {
	if s.SSO == nil || !strings.HasPrefix(r.URL.Path, "/sso/") {
		return false
	}
	switch {
	case r.URL.Path == "/sso/login" && r.Method == http.MethodPost:
		s.ssoLogin(w, r)
	case r.URL.Path == "/sso/logout" && r.Method == http.MethodPost:
		s.ssoLogout(w, r)
	case r.URL.Path == "/sso/ticket" && r.Method == http.MethodGet:
		s.ssoTicket(w, r)
	case r.URL.Path == "/sso/forward-auth" && r.Method == http.MethodGet:
		s.ssoForwardAuth(w, r)
	default:
		http.NotFound(w, r)
	}
	return true
}

func (s *Server) ssoLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	tok, acct, err := s.SSO.Login(r.Context(), body.Username, body.Password)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SSOCookie,
		Value:    tok,
		Path:     "/sso/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"username": acct.Username, "groups": acct.Groups})
}

func (s *Server) ssoLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SSOCookie); err == nil {
		_ = s.SSO.Logout(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: SSOCookie, Value: "", Path: "/sso/", MaxAge: -1, HttpOnly: true, Secure: true})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) ssoTicket(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(SSOCookie)
	if err != nil || c.Value == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ticket, err := s.SSO.IssueTicket(r.Context(), c.Value)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"ticket": ticket})
}

func (s *Server) ssoForwardAuth(w http.ResponseWriter, r *http.Request) {
	var sessTok string
	if c, err := r.Cookie(SSOCookie); err == nil {
		sessTok = c.Value
	}
	ticketTok := r.Header.Get("X-Airctl-SSO-Ticket")
	var reqGroups []string
	if raw := strings.TrimSpace(r.URL.Query().Get("groups")); raw != "" {
		for _, g := range strings.Split(raw, ",") {
			if g = strings.TrimSpace(g); g != "" {
				reqGroups = append(reqGroups, g)
			}
		}
	}
	t, err := s.SSO.VerifyForwardAuth(r.Context(), sessTok, ticketTok, reqGroups)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Remote-User", t.Sub)
	w.Header().Set("Remote-Groups", strings.Join(t.Groups, ","))
	w.WriteHeader(http.StatusOK)
}
