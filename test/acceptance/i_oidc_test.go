//go:build harness

package acceptance

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
)

// I-OIDC: the isolated SSO OIDC provider against the real control service:
// clients and signing keys are managed under sso.oidc.*, discovery and JWKS
// are public, rotated keys stay in JWKS for the configured grace, and
// deleting a client is recorded.
func TestI_OIDCProvider(t *testing.T) {
	ok(t, "root", "sso", "account", "create", "probe", "--password", "probe-password-12", "--yes")
	created := decode[api.OIDCClientCreated](t, ok(t, "root", "sso", "oidc", "client", "create", "probe",
		"--redirect-uri", "https://app.example/cb", "--alg", string(oidc.EdDSA), "--yes"))
	if created.ID != "probe" || created.Secret == "" {
		t.Fatalf("created %+v", created)
	}
	var disc api.OIDCDiscovery
	if status, b := ctlHTTP(t, http.MethodGet, api.OIDCPathDiscovery, "", nil, ""); status != http.StatusOK || json.Unmarshal(b, &disc) != nil || disc.Issuer == "" {
		t.Fatalf("discovery %d", status)
	}
	if len(disc.GrantTypes) != 1 || disc.GrantTypes[0] != oidc.GrantCode {
		t.Fatalf("grant types %+v", disc.GrantTypes)
	}
	// first rotate provisions the algorithm's current key
	ok(t, "root", "sso", "oidc", "key", "rotate", "EdDSA", "--yes")
	keys := decode[[]api.OIDCKeyInfo](t, ok(t, "root", "sso", "oidc", "key", "list"))
	if len(keys) < 1 {
		t.Fatalf("keys %+v", keys)
	}
	ok(t, "root", "sso", "oidc", "key", "rotate", "EdDSA", "--yes")
	if r := as("root", "sso", "oidc", "key", "rotate", "--yes"); r.Code == 0 {
		t.Fatal("rotate without an algorithm was accepted")
	}
	deny(t, api.CodeInvalid, "root", "setting", "system", "set", "sso.oidc.rotation_grace_seconds", "59", "--yes")
	ok(t, "root", "setting", "system", "set", "sso.oidc.rotation_grace_seconds", "60", "--yes")
	left := decode[[]api.OIDCKeyInfo](t, ok(t, "root", "sso", "oidc", "key", "list", "--alg", "EdDSA"))
	retiring := 0
	for _, k := range left {
		if !k.Current && k.RetireAt > 0 && k.RetireAt-time.Now().Unix() <= 60 {
			retiring++
		}
	}
	if retiring < 1 {
		t.Fatalf("EdDSA keys after grace 60s: %+v", left)
	}
	ok(t, "root", "setting", "system", "set", "sso.oidc.rotation_grace_seconds", "3600", "--yes")
	var set api.JWKSet
	if status, b := ctlHTTP(t, http.MethodGet, api.OIDCPathJWKS, "", nil, ""); status != http.StatusOK || json.Unmarshal(b, &set) != nil || len(set.Keys) < 2 {
		t.Fatalf("jwks after rotate %d: %d keys", status, len(set.Keys))
	}
	deny(t, api.CodeDenied, "bob", "sso", "oidc", "client", "list")
	ok(t, "root", "sso", "oidc", "client", "delete", "probe", "--yes")
	ok(t, "root", "sso", "account", "delete", "probe", "--yes")
}
