package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/sso"
	dsso "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/sso"
)

type stubSSO struct {
	loginTok   string
	loginAcct  dsso.Account
	loginErr   error
	logoutErr  error
	loggedOut  []string
	ticket     string
	ticketErr  error
	fwdTicket  dsso.Ticket
	fwdErr     error
	lastGroups []string
}

func (f *stubSSO) Login(_ context.Context, username, password string) (string, dsso.Account, error) {
	if f.loginErr != nil {
		return "", dsso.Account{}, f.loginErr
	}
	if username == "" || password == "" {
		return "", dsso.Account{}, errors.New("invalid credentials")
	}
	return f.loginTok, f.loginAcct, nil
}

func (f *stubSSO) Logout(_ context.Context, token string) error {
	f.loggedOut = append(f.loggedOut, token)
	return f.logoutErr
}

func (f *stubSSO) IssueTicket(_ context.Context, sessionToken string) (string, error) {
	if f.ticketErr != nil || sessionToken == "" {
		if f.ticketErr != nil {
			return "", f.ticketErr
		}
		return "", errors.New("missing session")
	}
	return f.ticket, nil
}

func (f *stubSSO) VerifyForwardAuth(_ context.Context, _, _ string, requiredGroups []string) (dsso.Ticket, error) {
	f.lastGroups = append([]string{}, requiredGroups...)
	if f.fwdErr != nil {
		return dsso.Ticket{}, f.fwdErr
	}
	return f.fwdTicket, nil
}

func (f *stubSSO) OIDCDiscovery() (api.OIDCDiscovery, error) { return api.OIDCDiscovery{}, nil }
func (f *stubSSO) OIDCJWKS(context.Context) (api.JWKSet, error) {
	return api.JWKSet{}, nil
}
func (f *stubSSO) OIDCAuthorize(context.Context, string, api.OIDCAuthorizeParams) (api.OIDCAuthorizeResult, error) {
	return api.OIDCAuthorizeResult{}, nil
}
func (f *stubSSO) OIDCToken(context.Context, api.OIDCTokenParams) (api.OIDCTokenResult, error) {
	return api.OIDCTokenResult{}, nil
}
func (f *stubSSO) OIDCUserInfo(context.Context, string) (api.OIDCUserInfoResult, error) {
	return api.OIDCUserInfoResult{}, nil
}

func TestSSORedirectValidationAndCSRF(t *testing.T) {
	s, _ := newServer()
	s.AllowedHosts = []string{"ctl.example", "app.example"}
	s.SSO = &stubSSO{}

	for _, unsafe := range []string{"", "//evil.example/cb", `/\evil.example`, "http://app.example/cb", "https://evil.example/cb"} {
		if got := s.validateSSORedirect(unsafe); got != "" {
			t.Errorf("validateSSORedirect(%q) = %q, want empty", unsafe, got)
		}
	}
	for _, safe := range []string{"/app/home", "https://app.example/oauth/callback"} {
		if got := s.validateSSORedirect(safe); got != safe {
			t.Errorf("validateSSORedirect(%q) = %q, want %q", safe, got, safe)
		}
	}

	// Missing X-AirCreach-Request and Origin must be rejected on POST /sso/login.
	w := do(s, http.MethodPost, "/sso/login", `{"username":"u","password":"p"}`, map[string]string{RequestHeader: ""})
	if w.Code != http.StatusForbidden {
		t.Fatalf("POST /sso/login without CSRF header/Origin: status %d, want 403", w.Code)
	}
}

func TestSSOLoginLogoutTicketAndForwardAuth(t *testing.T) {
	s, _ := newServer()
	st := &stubSSO{
		loginTok:  "sso-tok-1",
		loginAcct: dsso.Account{Username: "alice", Groups: []string{"ops"}},
		ticket:    "tkt-1",
		fwdTicket: dsso.Ticket{Sub: "alice", Email: "alice@example", Groups: []string{"ops", "dev"}},
	}
	s.SSO = st

	// Successful JSON login sets isolated airctl_sso_session cookie.
	w := do(s, http.MethodPost, "/sso/login", `{"username":"alice","password":"valid-password"}`, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("login status %d: %s", w.Code, w.Body)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != SSOCookie || cookies[0].Value != "sso-tok-1" || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected SSO cookie: %+v", cookies)
	}

	// Bad credentials return 401.
	st.loginErr = errors.New("bad password")
	if w := do(s, http.MethodPost, "/sso/login", `{"username":"alice","password":"wrong"}`, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad login status %d, want 401", w.Code)
	}
	st.loginErr = nil

	// /sso/ticket requires cookie and returns JSON ticket.
	if w := do(s, http.MethodGet, "/sso/ticket", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("ticket without cookie: %d, want 401", w.Code)
	}
	w = do(s, http.MethodGet, "/sso/ticket", "", map[string]string{"Cookie": SSOCookie + "=sso-tok-1"})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ticket":"tkt-1"`) {
		t.Fatalf("ticket with cookie: %d %s", w.Code, w.Body)
	}

	// /sso/forward-auth returns Remote-* identity headers and passes group list.
	w = do(s, http.MethodGet, "/sso/forward-auth", "", map[string]string{
		"Cookie":                 SSOCookie + "=sso-tok-1",
		"X-AirCreach-SSO-Groups": "ops, dev",
	})
	if w.Code != http.StatusOK || w.Header().Get("Remote-User") != "alice" || w.Header().Get("Remote-Groups") != "ops,dev" || w.Header().Get("Remote-Email") != "alice@example" {
		t.Fatalf("forward-auth ok: %d %+v", w.Code, w.Header())
	}
	if len(st.lastGroups) != 2 || st.lastGroups[0] != "ops" || st.lastGroups[1] != "dev" {
		t.Fatalf("lastGroups = %+v", st.lastGroups)
	}

	// Group denial returns 403; unauthenticated browser forward-auth redirects to /sso/login.
	st.fwdErr = sso.ErrGroupDenied
	if w := do(s, http.MethodGet, "/sso/forward-auth", "", nil); w.Code != http.StatusForbidden {
		t.Fatalf("group denied status %d, want 403", w.Code)
	}
	st.fwdErr = errors.New("unauthenticated")
	r := httptest.NewRequest(http.MethodGet, "https://ctl.example/sso/forward-auth", nil)
	r.Host = "ctl.example"
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "ctl.example")
	r.Header.Set("X-Forwarded-Uri", "/grafana/")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, r)
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/sso/login?rd=") {
		t.Fatalf("forward-auth redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// Logout clears cookie and revokes session token.
	w = do(s, http.MethodPost, "/sso/logout", "", map[string]string{"Cookie": SSOCookie + "=sso-tok-1"})
	if w.Code != http.StatusNoContent || len(st.loggedOut) != 1 || st.loggedOut[0] != "sso-tok-1" {
		t.Fatalf("logout: %d loggedOut=%+v", w.Code, st.loggedOut)
	}
}
