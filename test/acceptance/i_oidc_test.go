//go:build harness

package acceptance

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
)

// I-OIDC: the OIDC provider against the real daemon: a confidential
// client gets a client_credentials token over the control service's link,
// the token acts as the client's account, the signing key is sealed with
// the real systemd-creds and rotates, and deleting the client refuses
// its tokens.
func TestI_OIDCClientCredentials(t *testing.T) {
	ok(t, "root", "identity", "account", "create", "probe-svc", "--role", "member", "--yes")
	created := decode[api.OIDCClientCreated](t, ok(t, "root", "identity", "oidc", "client", "create", "probe",
		"--account", "probe-svc", "--yes"))
	if created.Secret == "" {
		t.Fatal("no client secret")
	}
	// the provider endpoints of the control service's HTTP listener
	var disc api.OIDCDiscovery
	if status, b := ctlHTTP(t, http.MethodGet, api.OIDCPathDiscovery, "", nil, ""); status != http.StatusOK || json.Unmarshal(b, &disc) != nil || disc.Issuer != "https://ctl.test" {
		t.Fatalf("discovery %d: %s", status, b)
	}
	var tok api.OIDCTokenResult
	form := url.Values{"grant_type": {oidc.GrantClient}, "client_id": {"probe"}, "client_secret": {created.Secret}}
	if status, b := ctlForm(t, api.OIDCPathToken, form); status != http.StatusOK || json.Unmarshal(b, &tok) != nil || tok.AccessToken == "" {
		t.Fatalf("token %d: %s", status, b)
	}
	var who api.WhoamiResult
	if err := ctlOp(t, api.OpIdentityWhoami, tok.AccessToken, &who); err != nil ||
		who.Account != "probe-svc" || !slices.Equal(who.Roles, []string{"member"}) || who.Via != "oidc" {
		t.Fatalf("whoami with the access token: %+v %v", who, err)
	}
	keys := decode[[]api.OIDCKeyInfo](t, ok(t, "root", "identity", "oidc", "key", "list"))
	if len(keys) != 3 {
		t.Fatalf("keys %+v: want one current key per algorithm", keys)
	}
	for _, k := range keys {
		if !k.Current {
			t.Fatalf("keys %+v", keys)
		}
	}
	ok(t, "root", "identity", "oidc", "key", "rotate", "--alg", "EdDSA", "--yes")
	if r := as("root", "identity", "oidc", "key", "rotate", "--yes"); r.Code == 0 {
		t.Fatal("rotate without --alg was accepted")
	}
	deny(t, api.CodeInvalid, "root", "setting", "system", "set", "identity.oidc.rotation_grace_seconds", "59", "--yes")
	ok(t, "root", "setting", "system", "set", "identity.oidc.rotation_grace_seconds", "60", "--yes")
	if left := decode[[]api.OIDCKeyInfo](t, ok(t, "root", "identity", "oidc", "key", "list", "--alg", "EdDSA")); len(left) != 2 || left[0].RetireAt-time.Now().Unix() > 60 {
		t.Fatalf("EdDSA keys after the grace was set to 60s: %+v", left)
	}
	ok(t, "root", "setting", "system", "set", "identity.oidc.rotation_grace_seconds", "600", "--yes")
	var set api.JWKSet
	if status, b := ctlHTTP(t, http.MethodGet, api.OIDCPathJWKS, "", nil, ""); status != http.StatusOK || json.Unmarshal(b, &set) != nil || len(set.Keys) != 4 {
		t.Fatalf("jwks after rotate %d: %d keys", status, len(set.Keys))
	}
	// a token signed by the new key (sealed with the CTL master key after
	// rotation) still acts as the account
	if status, b := ctlForm(t, api.OIDCPathToken, form); status != http.StatusOK || json.Unmarshal(b, &tok) != nil {
		t.Fatalf("token after rotate %d", status)
	}
	var out json.RawMessage
	if err := ctlOp(t, api.OpIdentityWhoami, tok.AccessToken, &out); err != nil {
		t.Fatalf("whoami after rotate: %v", err)
	}
	deny(t, api.CodeDenied, "bob", "identity", "oidc", "client", "list")
	ok(t, "root", "identity", "oidc", "client", "delete", "probe", "--yes")
	if err := ctlOp(t, api.OpIdentityWhoami, tok.AccessToken, &out); err == nil {
		t.Fatal("token of a deleted client accepted")
	}
}
