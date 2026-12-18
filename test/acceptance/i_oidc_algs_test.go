//go:build harness

package acceptance

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
)

// I-OIDC-Algs: each supported signing algorithm has keys in JWKS; clients
// can be registered per algorithm (Authorization Code + PKCE only).
func TestI_OIDCAlgorithms(t *testing.T) {
	ok(t, "root", "sso", "account", "create", "algs", "--password", "algs-password-12", "--yes")
	for _, alg := range []string{string(oidc.EdDSA), string(oidc.RS256)} {
		id := "cli-" + alg
		created := decode[api.OIDCClientCreated](t, ok(t, "root", "sso", "oidc", "client", "create", id,
			"--redirect-uri", "https://app.example/cb", "--alg", alg, "--yes"))
		if created.ID != id || created.Secret == "" {
			t.Fatalf("%s created %+v", alg, created)
		}
	}
	var set api.JWKSet
	if status, b := ctlHTTP(t, http.MethodGet, api.OIDCPathJWKS, "", nil, ""); status != http.StatusOK || json.Unmarshal(b, &set) != nil {
		t.Fatalf("jwks %d", status)
	}
	algs := map[string]bool{}
	for _, k := range set.Keys {
		algs[k.Alg] = true
	}
	for _, alg := range []string{string(oidc.EdDSA), string(oidc.RS256)} {
		if !algs[alg] {
			t.Fatalf("jwks missing %s: %+v", alg, set.Keys)
		}
	}
	for _, alg := range []string{string(oidc.EdDSA), string(oidc.RS256)} {
		ok(t, "root", "sso", "oidc", "client", "delete", "cli-"+alg, "--yes")
	}
	ok(t, "root", "sso", "account", "delete", "algs", "--yes")
}
