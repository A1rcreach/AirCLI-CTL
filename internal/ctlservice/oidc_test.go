package ctlservice

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func TestOIDCEndpoints(t *testing.T) {
	s, d := newServer()
	w := do(s, http.MethodGet, api.OIDCPathDiscovery, "", nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), "result") || d.calls[0].op != api.OpIdentityOIDCDiscovery || d.calls[0].env.Token != "" {
		t.Fatalf("discovery %d %s %+v", w.Code, w.Body, d.calls)
	}
	w = do(s, http.MethodGet, api.OIDCPathAuthorize+"?client_id=c&state=s", "", nil)
	if w.Code != http.StatusFound || w.Header().Get("Location") != ConsentPath+"?client_id=c&state=s" {
		t.Fatalf("authorize %d %v", w.Code, w.Header())
	}
	// the token endpoint takes a form (no console request header) and
	// client_secret_basic
	w = do(s, http.MethodPost, api.OIDCPathToken, "grant_type=client_credentials&scope=airctl",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded", RequestHeader: "", "Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("probe:s3cret"))})
	c := d.calls[len(d.calls)-1]
	if w.Code != 200 || c.op != api.OpIdentityOIDCToken || !strings.Contains(c.params, `"client_id":"probe"`) || !strings.Contains(c.params, `"client_secret":"s3cret"`) {
		t.Fatalf("token %d %s %+v", w.Code, w.Body, c)
	}
	d.err = &api.Error{Code: api.CodeDenied, Message: "invalid_client"}
	w = do(s, http.MethodPost, api.OIDCPathToken, "grant_type=client_credentials&client_id=x",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"error":"invalid_client"`) {
		t.Fatalf("token refusal %d %s", w.Code, w.Body)
	}
	d.err = nil
	// a bearer access token is forwarded with channel oidc; the token op
	// is not reachable through /api/op
	w = do(s, http.MethodPost, "/api/op/service.list", "{}", map[string]string{"Authorization": "Bearer a.b.c"})
	c = d.calls[len(d.calls)-1]
	if w.Code != 200 || c.env.Token != "a.b.c" || c.env.Via != ViaOIDC {
		t.Fatalf("bearer %d %+v", w.Code, c)
	}
	if w = do(s, http.MethodPost, "/api/op/identity.oidc.token", "{}", nil); w.Code != http.StatusNotFound {
		t.Fatalf("token via /api/op: %d", w.Code)
	}
}
