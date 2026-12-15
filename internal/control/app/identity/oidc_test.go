package identity

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func pkce(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// The authorization code flow with PKCE, client credentials, bearer
// access tokens, key rotation and revocation by client or account.
func TestOIDCProvider(t *testing.T) {
	m, clk := newModule(t)
	creds := &hostfake.Sealer{}
	m.OIDC, m.Sealer = OIDC{Issuer: "https://ctl.example"}, creds
	ctx := context.Background()
	root := RootCaller()
	ctl := module.Caller{Via: ViaWeb}
	res, err := m.oidcClientCreate(call(ctx, root, &api.OIDCClientCreateParams{ID: "probe", RedirectURIs: []string{"https://app.example/cb"}, Account: "carol"}))
	if err != nil {
		t.Fatal(err)
	}
	secret := res.(api.OIDCClientCreated).Secret
	if secret == "" {
		t.Fatal("no secret for a confidential client")
	}
	if _, err := m.oidcClientCreate(call(ctx, root, &api.OIDCClientCreateParams{ID: "pub", Public: true, Account: "carol"})); err == nil {
		t.Error("public client with an account accepted")
	}
	verifier := strings.Repeat("v", 50)
	az := &api.OIDCAuthorizeParams{ClientID: "probe", RedirectURI: "https://app.example/cb", Scope: "openid airctl", State: "st", Nonce: "n1",
		CodeChallenge: pkce(verifier), CodeChallengeMethod: "S256"}
	if _, err := m.oidcAuthorize(call(ctx, root, az)); err == nil {
		t.Error("root authorized a client")
	}
	bad := *az
	bad.RedirectURI = "https://evil.example/cb"
	if _, err := m.oidcAuthorize(call(ctx, module.Caller{User: "bob", Roles: []string{"member"}}, &bad)); err == nil {
		t.Error("unregistered redirect accepted")
	}
	out, err := m.oidcAuthorize(call(ctx, module.Caller{User: "bob", Roles: []string{"member"}}, az))
	if err != nil {
		t.Fatal(err)
	}
	loc, _ := url.Parse(out.(api.OIDCAuthorizeResult).Location)
	code := loc.Query().Get("code")
	if loc.Host != "app.example" || code == "" || loc.Query().Get("state") != "st" {
		t.Fatalf("location %s", loc)
	}
	tp := &api.OIDCTokenParams{GrantType: oidc.GrantCode, Code: code, RedirectURI: az.RedirectURI, CodeVerifier: verifier, ClientID: "probe", ClientSecret: secret}
	if _, err := m.oidcToken(call(ctx, module.Caller{User: "bob"}, tp)); err == nil {
		t.Error("token endpoint answered a non-CTL caller")
	}
	wrong := *tp
	wrong.CodeVerifier = strings.Repeat("w", 50)
	if _, err := m.oidcToken(call(ctx, ctl, &wrong)); err == nil || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatalf("wrong verifier: %v", err)
	}
	// the code was spent by the failed attempt: redeem a fresh one
	out, _ = m.oidcAuthorize(call(ctx, module.Caller{User: "bob", Roles: []string{"member"}}, az))
	loc, _ = url.Parse(out.(api.OIDCAuthorizeResult).Location)
	tp.Code = loc.Query().Get("code")
	tr, err := m.oidcToken(call(ctx, ctl, tp))
	if err != nil {
		t.Fatal(err)
	}
	tok := tr.(api.OIDCTokenResult)
	if tok.IDToken == "" || tok.TokenType != "Bearer" {
		t.Fatalf("token result %+v", tok)
	}
	if _, err := m.oidcToken(call(ctx, ctl, tp)); err == nil {
		t.Error("a code was redeemed twice")
	}
	s, err := m.Bearer(ctx, tok.AccessToken, did.CTLService, "oidc")
	if err != nil || s.User != "bob" || !slices.Equal(s.Roles, []string{"member"}) || s.Delegate != did.CTLService {
		t.Fatalf("represent: %+v %v", s, err)
	}
	if _, err := m.Bearer(ctx, tok.IDToken, did.CTLService, "oidc"); err == nil {
		t.Error("an ID token was accepted as an access token")
	}
	// client credentials act as the client's account
	cc := &api.OIDCTokenParams{GrantType: oidc.GrantClient, ClientID: "probe", ClientSecret: secret}
	tr, err = m.oidcToken(call(ctx, ctl, cc))
	if err != nil {
		t.Fatal(err)
	}
	cct := tr.(api.OIDCTokenResult).AccessToken
	if s, err := m.Bearer(ctx, cct, did.CTLService, "oidc"); err != nil || s.User != "carol" {
		t.Fatalf("client credentials: %+v %v", s, err)
	}
	cc.ClientSecret = "nope"
	if _, err := m.oidcToken(call(ctx, ctl, cc)); err == nil || !strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("bad secret: %v", err)
	}
	// rotation: the old key verifies until it retires, then the sweep
	// removes it
	if _, err := m.oidcKeyRotate(call(ctx, root, &api.OIDCKeyRotateParams{Alg: "EdDSA"})); err != nil {
		t.Fatal(err)
	}
	keys, _ := m.oidcKeyList(call(ctx, root, &api.OIDCKeyListParams{Alg: "EdDSA"}))
	if ks := keys.([]api.OIDCKeyInfo); len(ks) != 2 || ks[0].Current || !ks[1].Current {
		t.Fatalf("keys after rotate %+v", ks)
	}
	if _, err := m.Bearer(ctx, cct, did.CTLService, "oidc"); err != nil {
		t.Fatalf("token of the rotated-out key: %v", err)
	}
	clk.Advance(time.Duration(setting.IntValue((&Module{}).Settings().Default(OIDCRotationGrace))) * time.Second)
	if err := m.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	keys, _ = m.oidcKeyList(call(ctx, root, &api.OIDCKeyListParams{Alg: "EdDSA"}))
	if ks := keys.([]api.OIDCKeyInfo); len(ks) != 1 {
		t.Fatalf("keys after sweep %+v", ks)
	}
	// a fresh token; then deleting the client or disabling the account
	// refuses it at once
	cc.ClientSecret = secret
	tr, _ = m.oidcToken(call(ctx, ctl, cc))
	cct = tr.(api.OIDCTokenResult).AccessToken
	if _, err := m.Bearer(ctx, cct, did.CTLService, "oidc"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.change(true, func(a *port.Account, _ any) error { a.Disabled = true; return nil })(named(ctx, "carol", &api.NameParams{Name: "carol"})); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Bearer(ctx, cct, did.CTLService, "oidc"); err == nil {
		t.Error("token of a disabled account accepted")
	}
	if _, err := m.oidcClientDelete(call(ctx, root, &api.NameParams{Name: "probe"})); err != nil {
		t.Fatal(err)
	}
	s, err = m.Bearer(ctx, tok.AccessToken, did.CTLService, "oidc")
	if err == nil {
		t.Errorf("token of a deleted client accepted: %+v", s)
	}
	if creds.Sealed != 4 {
		t.Errorf("sealed %d keys, want 4 (one per algorithm, plus the rotation)", creds.Sealed)
	}
}
