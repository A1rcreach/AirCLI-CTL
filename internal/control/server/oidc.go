package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// ViaOIDC is the channel of requests that present an OIDC access token.
const ViaOIDC = "oidc"

// oidcRoute serves the OIDC endpoints; false if the path is not one.
// Discovery, JWKS and the token endpoint answer in the protocol's own
// JSON (no "result" envelope); the authorization endpoint hands the
// browser to the console's consent page, which posts
// identity.oidc.authorize and follows the returned location.
func (s *Server) oidcRoute(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case r.URL.Path == api.OIDCPathDiscovery && r.Method == http.MethodGet:
		s.oidcRead(w, r, api.OpIdentityOIDCDiscovery)
	case r.URL.Path == api.OIDCPathJWKS && r.Method == http.MethodGet:
		s.oidcRead(w, r, api.OpIdentityOIDCJWKS)
	case r.URL.Path == api.OIDCPathAuthorize && r.Method == http.MethodGet:
		http.Redirect(w, r, ConsentPath+"?"+r.URL.RawQuery, http.StatusFound)
	case r.URL.Path == api.OIDCPathToken && r.Method == http.MethodPost:
		s.oidcToken(w, r)
	default:
		return false
	}
	return true
}

// ConsentPath is the console page that asks the signed-in account to
// authorize a client.
const ConsentPath = "/console/oidc/authorize"

func (s *Server) oidcRead(w http.ResponseWriter, r *http.Request, op api.Op) {
	var out json.RawMessage
	if err := s.call(context.Background(), anonymous(), op, json.RawMessage("{}"), nil, &out); err != nil {
		status, code, msg, rid := mapError(err)
		s.fail(w, r, status, code, msg, rid)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

// oidcToken is the token endpoint (RFC 6749 §3.2): a form body; the
// client authenticates by client_secret_basic or client_secret_post.
func (s *Server) oidcToken(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") || r.ParseForm() != nil {
		oauthFail(w, http.StatusBadRequest, "invalid_request")
		return
	}
	f := r.PostForm
	p := api.OIDCTokenParams{GrantType: f.Get("grant_type"), Code: f.Get("code"), RedirectURI: f.Get("redirect_uri"),
		CodeVerifier: f.Get("code_verifier"), ClientID: f.Get("client_id"), ClientSecret: f.Get("client_secret"), Scope: f.Get("scope")}
	if id, secret, ok := r.BasicAuth(); ok {
		p.ClientID, p.ClientSecret = id, secret
	}
	var res api.OIDCTokenResult
	raw, _ := json.Marshal(p)
	if err := s.call(r.Context(), anonymous(), api.OpIdentityOIDCToken, raw, nil, &res); err != nil {
		var ae *api.Error
		if errors.As(err, &ae) && ae.Code == api.CodeDenied {
			code := strings.Fields(ae.Message + " invalid_grant")[0]
			status := http.StatusBadRequest
			if code == "invalid_client" {
				status = http.StatusUnauthorized
			}
			oauthFail(w, status, code)
			return
		}
		status, code, msg, rid := mapError(err)
		s.fail(w, r, status, code, msg, rid)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Pragma", "no-cache")
	_ = json.NewEncoder(w).Encode(res)
}

func oauthFail(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

// credential is the token a request presents: an OIDC access token in
// "Authorization: Bearer" or the session cookie, and its channel.
func credential(r *http.Request) (token, via string) {
	if b, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && b != "" {
		return b, ViaOIDC
	}
	if c, err := r.Cookie(SessionCookie); err == nil {
		return c.Value, Via
	}
	return "", Via
}
