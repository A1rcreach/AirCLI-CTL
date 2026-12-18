package server

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/sso"
	dsso "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/sso"
)

// SSOCookie holds the business-plane SSO session token, strictly isolated
// from the control-plane identity session cookie.
const SSOCookie = "airctl_sso_session"

// SSOService is the control-plane SSO use-case port needed by HTTP handlers.
type SSOService interface {
	Login(ctx context.Context, username, password string) (string, dsso.Account, error)
	Logout(ctx context.Context, token string) error
	IssueTicket(ctx context.Context, sessionToken string) (string, error)
	VerifyForwardAuth(ctx context.Context, sessionToken, ticketToken string, requiredGroups []string) (dsso.Ticket, error)
	OIDCDiscovery() (api.OIDCDiscovery, error)
	OIDCJWKS(ctx context.Context) (api.JWKSet, error)
	OIDCAuthorize(ctx context.Context, sessionToken string, p api.OIDCAuthorizeParams) (api.OIDCAuthorizeResult, error)
	OIDCToken(ctx context.Context, p api.OIDCTokenParams) (api.OIDCTokenResult, error)
	OIDCUserInfo(ctx context.Context, accessToken string) (api.OIDCUserInfoResult, error)
}

func (s *Server) ssoRoute(w http.ResponseWriter, r *http.Request) bool {
	if s.SSO == nil || !strings.HasPrefix(r.URL.Path, "/sso/") {
		return false
	}
	switch r.URL.Path {
	case "/sso/login":
		s.ssoLogin(w, r)
	case "/sso/logout":
		s.ssoLogout(w, r)
	case "/sso/ticket":
		s.ssoTicket(w, r)
	case "/sso/forward-auth":
		s.ssoForwardAuth(w, r)
	case "/sso/oidc/.well-known/openid-configuration":
		s.ssoOIDCDiscovery(w, r)
	case "/sso/oidc/jwks":
		s.ssoOIDCJWKS(w, r)
	case "/sso/oidc/authorize":
		s.ssoOIDCAuthorize(w, r)
	case "/sso/oidc/token":
		s.ssoOIDCToken(w, r)
	case "/sso/oidc/userinfo":
		s.ssoOIDCUserInfo(w, r)
	default:
		http.NotFound(w, r)
	}
	return true
}

func ssoCSRFOK(r *http.Request) bool {
	if r.Header.Get("X-AirCreach-Request") == "1" {
		return true
	}
	return sameOrigin(r)
}

func (s *Server) validateSSORedirect(rd string) string {
	rd = strings.TrimSpace(rd)
	if rd == "" {
		return ""
	}
	if strings.HasPrefix(rd, "/") && !strings.HasPrefix(rd, "//") && !strings.HasPrefix(rd, "/\\") {
		return rd
	}
	u, err := url.Parse(rd)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}
	if slices.Contains(s.AllowedHosts, u.Host) {
		return rd
	}
	return ""
}

func (s *Server) ssoLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rd := s.validateSSORedirect(r.URL.Query().Get("rd"))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(renderSSOLoginHTML(rd, "")))
		return
	case http.MethodPost:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !ssoCSRFOK(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	var username, password, rd string
	isForm := strings.HasPrefix(ct, "application/x-www-form-urlencoded")
	if isForm {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		username = r.FormValue("username")
		password = r.FormValue("password")
		rd = s.validateSSORedirect(r.FormValue("rd"))
	} else {
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		username = body.Username
		password = body.Password
	}
	tok, acct, err := s.SSO.Login(r.Context(), username, password)
	if err != nil {
		if isForm {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(renderSSOLoginHTML(rd, "Invalid username or password.")))
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SSOCookie,
		Value:    tok,
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	if isForm && rd != "" {
		http.Redirect(w, r, rd, http.StatusSeeOther)
		return
	}
	writeSSOJSON(w, http.StatusOK, map[string]any{"account": acct})
}

func (s *Server) ssoLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !ssoCSRFOK(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if c, err := r.Cookie(SSOCookie); err == nil {
		_ = s.SSO.Logout(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SSOCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) ssoTicket(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost && !ssoCSRFOK(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	c, err := r.Cookie(SSOCookie)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ticket, err := s.SSO.IssueTicket(r.Context(), c.Value)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	writeSSOJSON(w, http.StatusOK, map[string]string{"ticket": ticket})
}

func (s *Server) ssoForwardAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var sessTok string
	if c, err := r.Cookie(SSOCookie); err == nil {
		sessTok = c.Value
	}
	ticketTok := r.Header.Get("X-AirCreach-SSO-Ticket")
	var reqGroups []string
	if raw := strings.TrimSpace(r.Header.Get("X-AirCreach-SSO-Groups")); raw != "" {
		for _, g := range strings.Split(raw, ",") {
			if g = strings.TrimSpace(g); g != "" {
				reqGroups = append(reqGroups, g)
			}
		}
	}
	t, err := s.SSO.VerifyForwardAuth(r.Context(), sessTok, ticketTok, reqGroups)
	if err != nil {
		if errors.Is(err, sso.ErrGroupDenied) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Forwarded-Proto") != "" || r.Header.Get("X-Forwarded-Uri") != "" {
			loginURL := "/sso/login"
			if rd := s.forwardedRedirectURL(r); rd != "" {
				loginURL += "?rd=" + url.QueryEscape(rd)
			}
			http.Redirect(w, r, loginURL, http.StatusFound)
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Remote-User", t.Sub)
	w.Header().Set("Remote-Groups", strings.Join(t.Groups, ","))
	w.Header().Set("Remote-Email", t.Email)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) forwardedRedirectURL(r *http.Request) string {
	host := r.Header.Get("X-Forwarded-Host")
	uri := r.Header.Get("X-Forwarded-Uri")
	if host != "" && uri != "" {
		return s.validateSSORedirect("https://" + host + uri)
	}
	return s.validateSSORedirect(uri)
}

func (s *Server) ssoOIDCDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	doc, err := s.SSO.OIDCDiscovery()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeSSOJSON(w, http.StatusOK, doc)
}

func (s *Server) ssoOIDCJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	set, err := s.SSO.OIDCJWKS(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeSSOJSON(w, http.StatusOK, set)
}

func (s *Server) ssoOIDCAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	c, err := r.Cookie(SSOCookie)
	if err != nil || c.Value == "" {
		http.Redirect(w, r, "/sso/login?rd="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if rt := r.Form.Get("response_type"); rt != "" && rt != "code" {
		http.Error(w, "unsupported response_type", http.StatusBadRequest)
		return
	}
	p := api.OIDCAuthorizeParams{
		ClientID:            r.Form.Get("client_id"),
		RedirectURI:         r.Form.Get("redirect_uri"),
		Scope:               r.Form.Get("scope"),
		State:               r.Form.Get("state"),
		Nonce:               r.Form.Get("nonce"),
		CodeChallenge:       r.Form.Get("code_challenge"),
		CodeChallengeMethod: r.Form.Get("code_challenge_method"),
	}
	res, err := s.SSO.OIDCAuthorize(r.Context(), c.Value, p)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, res.Location, http.StatusFound)
}

func (s *Server) ssoOIDCToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var p api.OIDCTokenParams
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "application/json") {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&p); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
	} else {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		p = api.OIDCTokenParams{
			GrantType:    r.Form.Get("grant_type"),
			Code:         r.Form.Get("code"),
			RedirectURI:  r.Form.Get("redirect_uri"),
			ClientID:     r.Form.Get("client_id"),
			ClientSecret: r.Form.Get("client_secret"),
			CodeVerifier: r.Form.Get("code_verifier"),
		}
		if u, pass, ok := r.BasicAuth(); ok && p.ClientID == "" {
			p.ClientID = u
			p.ClientSecret = pass
		}
	}
	res, err := s.SSO.OIDCToken(r.Context(), p)
	if err != nil {
		writeSSOJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": err.Error()})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeSSOJSON(w, http.StatusOK, res)
}

func (s *Server) ssoOIDCUserInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	info, err := s.SSO.OIDCUserInfo(r.Context(), strings.TrimSpace(auth[len(prefix):]))
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	writeSSOJSON(w, http.StatusOK, info)
}

func writeSSOJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func renderSSOLoginHTML(rd, errMsg string) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AirCreach SSO</title><style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}form{background:#1e293b;padding:2rem;border-radius:12px;width:320px;box-shadow:0 10px 30px rgba(0,0,0,.4)}h1{font-size:1.25rem;margin:0 0 1rem}label{display:block;font-size:.85rem;margin:.75rem 0 .25rem}input{width:100%;box-sizing:border-box;padding:.5rem .65rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f8fafc}button{margin-top:1.25rem;width:100%;padding:.6rem;border:0;border-radius:6px;background:#38bdf8;color:#0f172a;font-weight:600;cursor:pointer}.err{color:#fca5a5;font-size:.85rem;margin:.5rem 0}</style></head><body><form method="post" action="/sso/login"><h1>Sign in</h1>`)
	if errMsg != "" {
		b.WriteString(`<p class="err">`)
		b.WriteString(html.EscapeString(errMsg))
		b.WriteString(`</p>`)
	}
	if rd != "" {
		b.WriteString(`<input type="hidden" name="rd" value="`)
		b.WriteString(html.EscapeString(rd))
		b.WriteString(`">`)
	}
	b.WriteString(`<label for="u">Username</label><input id="u" name="username" autocomplete="username" required><label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required><button type="submit">Continue</button></form></body></html>`)
	return b.String()
}
