//go:build harness

package acceptance

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/oidc"
)

// I-OIDC: the OIDC provider against the real daemon: a confidential
// client gets a client_credentials token over the CTL service's link,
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
	v, proof := fileKey(t)
	c, alive := linkDial(t, v, proof)
	if !alive {
		t.Fatal("link refused the current key")
	}
	defer c.Close()
	var disc oidc.Discovery
	if err := c.Call(api.OpIdentityOIDCDiscovery, api.Empty{}, &disc); err != nil || disc.Issuer != "https://ctl.test" {
		t.Fatalf("discovery: %+v %v", disc, err)
	}
	var tok api.OIDCTokenResult
	params := api.OIDCTokenParams{GrantType: oidc.GrantClient, ClientID: "probe", ClientSecret: created.Secret}
	if err := c.Call(api.OpIdentityOIDCToken, params, &tok); err != nil || tok.AccessToken == "" {
		t.Fatalf("token: %v", err)
	}
	var who api.WhoamiResult
	if err := c.CallAs(apiclient.Envelope{Token: tok.AccessToken, Via: "oidc"}, api.OpIdentityWhoami, api.Empty{}, &who); err != nil ||
		who.User != "probe-svc" || who.Role != "member" || who.Via != "oidc" {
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
	deny(t, api.CodeInvalid, "root", "system", "settings", "set", "oidc.key_grace_seconds", "59", "--yes")
	ok(t, "root", "system", "settings", "set", "oidc.key_grace_seconds", "60", "--yes")
	if left := decode[[]api.OIDCKeyInfo](t, ok(t, "root", "identity", "oidc", "key", "list", "--alg", "EdDSA")); len(left) != 2 || left[0].RetireAt-time.Now().Unix() > 60 {
		t.Fatalf("EdDSA keys after the grace was set to 60s: %+v", left)
	}
	ok(t, "root", "system", "settings", "set", "oidc.key_grace_seconds", "600", "--yes")
	var set oidc.JWKSet
	if err := c.Call(api.OpIdentityOIDCJWKS, api.Empty{}, &set); err != nil || len(set.Keys) != 4 {
		t.Fatalf("jwks after rotate: %d keys %v", len(set.Keys), err)
	}
	// a token signed by the new key (unsealed from systemd-creds after
	// rotation) still acts as the account
	if err := c.Call(api.OpIdentityOIDCToken, params, &tok); err != nil {
		t.Fatalf("token after rotate: %v", err)
	}
	var out json.RawMessage
	if err := c.CallAs(apiclient.Envelope{Token: tok.AccessToken, Via: "oidc"}, api.OpIdentityWhoami, api.Empty{}, &out); err != nil {
		t.Fatalf("whoami after rotate: %v", err)
	}
	deny(t, api.CodeDenied, "bob", "identity", "oidc", "client", "list")
	ok(t, "root", "identity", "oidc", "client", "delete", "probe", "--yes")
	if err := c.CallAs(apiclient.Envelope{Token: tok.AccessToken, Via: "oidc"}, api.OpIdentityWhoami, api.Empty{}, &out); err == nil {
		t.Fatal("token of a deleted client accepted")
	}
}
