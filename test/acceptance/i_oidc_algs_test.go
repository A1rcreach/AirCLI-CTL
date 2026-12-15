//go:build harness

package acceptance

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
)

// I-OIDC-ALGS: each of the three algorithms signs once against the real
// control service: the token's header names the client's algorithm and a key
// of the published JWK set of that algorithm, and the control service accepts
// the token as the client's account.
func TestI_OIDCEachAlg(t *testing.T) {
	ok(t, "root", "identity", "account", "create", "alg-svc", "--role", "member", "--yes")
	var set api.JWKSet
	if status, b := ctlHTTP(t, http.MethodGet, api.OIDCPathJWKS, "", nil, ""); status != http.StatusOK || json.Unmarshal(b, &set) != nil {
		t.Fatalf("jwks %d", status)
	}
	inSet := map[string]string{}
	for _, k := range set.Keys {
		inSet[k.Kid] = k.Alg
	}
	for _, alg := range oidc.Algs {
		id := "alg-" + strings.ToLower(string(alg))
		created := decode[api.OIDCClientCreated](t, ok(t, "root", "identity", "oidc", "client", "create", id,
			"--account", "alg-svc", "--sign-alg", string(alg), "--yes"))
		form := url.Values{"grant_type": {oidc.GrantClient}, "client_id": {id}, "client_secret": {created.Secret}}
		var tok api.OIDCTokenResult
		if status, b := ctlForm(t, api.OIDCPathToken, form); status != http.StatusOK || json.Unmarshal(b, &tok) != nil || tok.AccessToken == "" {
			t.Fatalf("%s token %d", alg, status)
		}
		hb, err := base64.RawURLEncoding.DecodeString(strings.Split(tok.AccessToken, ".")[0])
		var h struct{ Alg, Kid string }
		if err != nil || json.Unmarshal(hb, &h) != nil || h.Alg != string(alg) || inSet[h.Kid] != string(alg) {
			t.Fatalf("%s token header %+v (jwks says %q)", alg, h, inSet[h.Kid])
		}
		var who api.WhoamiResult
		if err := ctlOp(t, api.OpIdentityWhoami, tok.AccessToken, &who); err != nil || who.Account != "alg-svc" || who.Via != "oidc" {
			t.Fatalf("%s whoami: %+v %v", alg, who, err)
		}
		ok(t, "root", "identity", "oidc", "client", "delete", id, "--yes")
	}
	ok(t, "root", "identity", "account", "delete", "alg-svc", "--yes")
}
