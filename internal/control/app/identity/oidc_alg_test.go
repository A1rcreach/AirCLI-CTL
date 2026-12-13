package identity

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// provider is an OIDC module with the provider on and a client per
// algorithm ("c-eddsa", "c-es256", "c-rs256"; the first has no algorithm
// named: the default).
type provider struct {
	t       *testing.T
	m       *Module
	clk     *hostfake.Clock
	sealer  *hostfake.Sealer
	set     *testSettings
	ctx     context.Context
	root    module.Caller
	ctl     module.Caller
	secrets map[oidc.Alg]string
}

func clientOf(a oidc.Alg) string { return "c-" + strings.ToLower(string(a)) }

func newProvider(t *testing.T) *provider {
	m, clk := newModule(t)
	p := &provider{t: t, m: m, clk: clk, sealer: &hostfake.Sealer{}, set: m.Settings.(*testSettings), ctx: context.Background(),
		root: RootCaller(), ctl: module.Caller{Via: ViaWeb}, secrets: map[oidc.Alg]string{}}
	m.OIDC, m.Sealer = OIDC{Issuer: "https://ctl.example"}, p.sealer
	for _, a := range oidc.Algs {
		params := &api.OIDCClientCreateParams{ID: clientOf(a), RedirectURIs: []string{"https://app.example/cb"}, Account: "carol", SignAlg: string(a)}
		if a == oidc.DefaultAlg {
			params.SignAlg = ""
		}
		res, err := m.oidcClientCreate(call(p.ctx, p.root, params))
		if err != nil {
			t.Fatal(err)
		}
		p.secrets[a] = res.(api.OIDCClientCreated).Secret
	}
	if err := m.Sweep(p.ctx); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *provider) jwks() oidc.JWKSet {
	p.t.Helper()
	res, err := p.m.oidcJWKS(call(p.ctx, module.Caller{}, &api.Empty{}))
	if err != nil {
		p.t.Fatal(err)
	}
	return res.(oidc.JWKSet)
}

func (p *provider) keys(alg string) []api.OIDCKeyInfo {
	p.t.Helper()
	res, err := p.m.oidcKeyList(call(p.ctx, p.root, &api.OIDCKeyListParams{Alg: alg}))
	if err != nil {
		p.t.Fatal(err)
	}
	return res.([]api.OIDCKeyInfo)
}

func (p *provider) rotate(alg oidc.Alg) api.OIDCKeyInfo {
	p.t.Helper()
	res, err := p.m.oidcKeyRotate(call(p.ctx, p.root, &api.OIDCKeyRotateParams{Alg: string(alg)}))
	if err != nil {
		p.t.Fatal(err)
	}
	return res.(api.OIDCKeyInfo)
}

// clientToken gets an access token by client credentials.
func (p *provider) clientToken(alg oidc.Alg) string {
	p.t.Helper()
	res, err := p.m.oidcToken(call(p.ctx, p.ctl, &api.OIDCTokenParams{GrantType: oidc.GrantClient, ClientID: clientOf(alg), ClientSecret: p.secrets[alg]}))
	if err != nil {
		p.t.Fatal(err)
	}
	return res.(api.OIDCTokenResult).AccessToken
}

// codeTokens runs the authorization code flow with PKCE.
func (p *provider) codeTokens(alg oidc.Alg) api.OIDCTokenResult {
	p.t.Helper()
	verifier := strings.Repeat("v", 60)
	out, err := p.m.oidcAuthorize(call(p.ctx, module.Caller{User: "bob", Roles: []string{"user"}}, &api.OIDCAuthorizeParams{ClientID: clientOf(alg),
		RedirectURI: "https://app.example/cb", Scope: "openid airctl", Nonce: "n", CodeChallenge: pkce(verifier), CodeChallengeMethod: "S256"}))
	if err != nil {
		p.t.Fatal(err)
	}
	loc, _ := url.Parse(out.(api.OIDCAuthorizeResult).Location)
	res, err := p.m.oidcToken(call(p.ctx, p.ctl, &api.OIDCTokenParams{GrantType: oidc.GrantCode, Code: loc.Query().Get("code"),
		RedirectURI: "https://app.example/cb", CodeVerifier: verifier, ClientID: clientOf(alg), ClientSecret: p.secrets[alg]}))
	if err != nil {
		p.t.Fatal(err)
	}
	return res.(api.OIDCTokenResult)
}

func oidcB64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func header(t *testing.T, token string) (alg, kid string) {
	t.Helper()
	b, err := oidcB64(strings.Split(token, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	var h struct{ Alg, Kid string }
	if err := json.Unmarshal(b, &h); err != nil {
		t.Fatal(err)
	}
	return h.Alg, h.Kid
}

// The JWK set lists the live keys of all three algorithms, each with the
// right key type, curve, alg, use and kid; discovery names the three.
func TestJWKSListsAllAlgs(t *testing.T) {
	p := newProvider(t)
	want := map[string][2]string{"EdDSA": {"OKP", "Ed25519"}, "ES256": {"EC", "P-256"}, "RS256": {"RSA", ""}}
	set := p.jwks()
	if len(set.Keys) != 3 {
		t.Fatalf("%d keys, want one per algorithm", len(set.Keys))
	}
	for _, k := range set.Keys {
		w, ok := want[k.Alg]
		if !ok || k.Kty != w[0] || k.Crv != w[1] || k.Use != "sig" || k.Kid == "" {
			t.Errorf("jwk %+v", k)
		}
		delete(want, k.Alg)
	}
	if len(want) != 0 {
		t.Errorf("algorithms missing from the set: %v", want)
	}
	d, err := p.m.oidcDiscovery(call(p.ctx, module.Caller{}, &api.Empty{}))
	if err != nil || strings.Join(d.(oidc.Discovery).SigningAlgs, ",") != "EdDSA,ES256,RS256" {
		t.Fatalf("discovery %+v %v", d, err)
	}
	// the private halves are sealed, never stored as they are
	var recs []port.OIDCKey
	_ = p.m.Store.Read(p.ctx, func(r Repo) error {
		ks, err := r.ListOIDCKeys()
		recs = append(recs, ks...)
		return err
	})
	for _, k := range recs {
		if _, err := x509.ParsePKCS8PrivateKey(k.Sealed); err == nil || !bytes.HasPrefix(k.Sealed, []byte("FAKESEAL")) {
			t.Fatal("a signing key is stored unsealed")
		}
		der, err := p.sealer.Open(keyBinding(k.ID, oidc.Alg(k.Alg)), k.Sealed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x509.ParsePKCS8PrivateKey(der); err != nil {
			t.Fatalf("a sealed key does not hold a PKCS #8 key: %v", err)
		}
	}
}

// tokenSet is the kid -> alg of the provider's JWK set.
func (p *provider) tokenSet() map[string]string {
	in := map[string]string{}
	for _, k := range p.jwks().Keys {
		in[k.Kid] = k.Alg
	}
	return in
}

// onlySub: a token names its account by sub and carries no roles,
// groups or permissions (each request is decided on the account's roles
// as they are then); the other claims are the JWT's own.
func onlySub(t *testing.T, what, token string) {
	t.Helper()
	b, err := oidcB64(strings.Split(token, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"iss": true, "sub": true, "aud": true, "exp": true, "iat": true, "client_id": true, "scope": true, "nonce": true}
	for c := range m {
		if !allowed[c] {
			t.Errorf("%s carries claim %q", what, c)
		}
	}
	if m["sub"] == "" || m["sub"] == nil {
		t.Errorf("%s has no sub", what)
	}
}

// TestAuthCodeEachAlg: the authorization code flow with PKCE signs the
// access and ID tokens with the client's algorithm, under a key of the JWK
// set; the access token acts as the consenting account and carries only
// its sub.
func TestAuthCodeEachAlg(t *testing.T) {
	p := newProvider(t)
	inSet := p.tokenSet()
	for _, alg := range oidc.Algs {
		code := p.codeTokens(alg)
		for name, tok := range map[string]string{"access": code.AccessToken, "id": code.IDToken} {
			a, kid := header(t, tok)
			if a != string(alg) || inSet[kid] != string(alg) {
				t.Errorf("%s %s token: header alg %s kid %s (set says %q)", alg, name, a, kid, inSet[kid])
			}
			onlySub(t, string(alg)+" "+name+" token", tok)
		}
		if s, err := p.m.Bearer(p.ctx, code.AccessToken, did.CTLService, "oidc"); err != nil || s.User != "bob" {
			t.Errorf("%s: code token represents %+v %v", alg, s, err)
		}
	}
}

// TestClientCredentialsEachAlg: client credentials tokens are signed with
// the client's algorithm (EdDSA when none was named) and act as the
// account the client was registered for; an algorithm the provider does
// not sign with is refused at registration.
func TestClientCredentialsEachAlg(t *testing.T) {
	p := newProvider(t)
	inSet := p.tokenSet()
	for _, alg := range oidc.Algs {
		tok := p.clientToken(alg)
		a, kid := header(t, tok)
		if a != string(alg) || inSet[kid] != string(alg) {
			t.Errorf("%s client token: header alg %s kid %s (set says %q)", alg, a, kid, inSet[kid])
		}
		onlySub(t, string(alg)+" client token", tok)
		if s, err := p.m.Bearer(p.ctx, tok, did.CTLService, "oidc"); err != nil || s.User != "carol" {
			t.Errorf("%s: client credentials token represents %+v %v", alg, s, err)
		}
	}
	for _, bad := range []string{"HS256", "none", "ES384"} {
		if _, err := p.m.oidcClientCreate(call(p.ctx, p.root, &api.OIDCClientCreateParams{ID: "bad", Public: true, RedirectURIs: []string{"https://a.example/cb"}, SignAlg: bad})); err == nil {
			t.Errorf("%s client accepted", bad)
		}
	}
	infos, _ := p.m.oidcClientList(call(p.ctx, p.root, &api.Empty{}))
	for _, c := range infos.([]api.OIDCClientInfo) {
		want := strings.ToUpper(strings.TrimPrefix(c.ID, "c-"))
		if c.ID == "c-eddsa" {
			want = "EdDSA"
		}
		if c.SignAlg != want {
			t.Errorf("client %s signs with %s, want %s", c.ID, c.SignAlg, want)
		}
	}
}

// Rotation is per algorithm: the other algorithms' keys stay as they are,
// the rotated-out key verifies during the grace period and not after it.
func TestRotateOneAlgOnly(t *testing.T) {
	p := newProvider(t)
	cur := map[string]string{}
	for _, a := range oidc.Algs {
		ks := p.keys(string(a))
		if len(ks) != 1 || !ks[0].Current || ks[0].Alg != string(a) {
			t.Fatalf("%s keys %+v", a, ks)
		}
		cur[string(a)] = ks[0].ID
	}
	old := p.clientToken(oidc.ES256)
	fresh := p.rotate(oidc.ES256)
	if fresh.Alg != "ES256" || fresh.ID == cur["ES256"] {
		t.Fatalf("rotated %+v", fresh)
	}
	for _, a := range []oidc.Alg{oidc.EdDSA, oidc.RS256} {
		if ks := p.keys(string(a)); len(ks) != 1 || ks[0].ID != cur[string(a)] || !ks[0].Current {
			t.Errorf("rotating ES256 touched %s: %+v", a, ks)
		}
	}
	ks := p.keys("ES256")
	if len(ks) != 2 || ks[0].ID != cur["ES256"] || ks[0].Current || !ks[1].Current || ks[1].ID != fresh.ID {
		t.Fatalf("ES256 keys after rotate %+v", ks)
	}
	if want := p.clk.Now().Unix() + 600; ks[0].RetireAt != want {
		t.Errorf("retire_at %d, want %d (rotation + 10 minute default)", ks[0].RetireAt, want)
	}
	if len(p.jwks().Keys) != 4 {
		t.Errorf("the set has %d keys during the grace period, want 4", len(p.jwks().Keys))
	}
	// new tokens use the new key; the old token still verifies
	if _, kid := header(t, p.clientToken(oidc.ES256)); kid != fresh.ID {
		t.Errorf("new token signed by %s, not the rotated-in key", kid)
	}
	if _, err := p.m.Bearer(p.ctx, old, did.CTLService, "oidc"); err != nil {
		t.Fatalf("token of the rotated-out key during the grace period: %v", err)
	}
	// (an access token lives 5 minutes, so from here the key is checked, not the token)
	p.clk.Advance(599 * time.Second)
	if keys, _, _ := p.m.publicKeys(p.ctx); keys[cur["ES256"]].Key == nil {
		t.Fatal("the rotated-out key stopped verifying one second before its grace ends")
	}
	p.clk.Advance(time.Second)
	if keys, _, _ := p.m.publicKeys(p.ctx); keys[cur["ES256"]].Key != nil {
		t.Error("the rotated-out key still verifies after the grace period")
	}
	if n := len(p.jwks().Keys); n != 3 {
		t.Errorf("the set has %d keys after the grace period, want 3", n)
	}
	if len(p.keys("ES256")) != 1 {
		t.Errorf("the list shows the expired key: %+v", p.keys("ES256"))
	}
	for _, bad := range []string{"", "none", "hs256"} {
		if _, err := p.m.oidcKeyRotate(call(p.ctx, p.root, &api.OIDCKeyRotateParams{Alg: bad})); err == nil {
			t.Errorf("rotate with alg %q accepted", bad)
		}
	}
}

// The grace period is the identity.oidc.rotation_grace_seconds setting read at the
// moment of the question: shortening it ends the grace of keys already
// rotated out, lengthening it brings back those the sweep has not deleted.
func TestOIDCRotationGraceFollowsTheSetting(t *testing.T) {
	p := newProvider(t)
	verifies := func(kid string) bool {
		keys, _, err := p.m.publicKeys(p.ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, ok := keys[kid]
		return ok
	}
	for _, alg := range oidc.Algs {
		old := p.keys(string(alg))[0].ID
		p.rotate(alg)
		p.clk.Advance(200 * time.Second)
		if !verifies(old) {
			t.Fatalf("%s: rotated-out key gone after 200s of a 600s grace", alg)
		}
		// shorten: 200s have passed, so a grace of 120s is already over
		p.set.set(setting.OIDCRotationGrace, 120)
		if verifies(old) {
			t.Fatalf("%s: shortening the grace to 120s did not end it at once", alg)
		}
		for _, k := range p.jwks().Keys {
			if k.Kid == old {
				t.Fatalf("%s: JWKS still lists a key past its (shortened) grace", alg)
			}
		}
		// lengthen: the row is still there (no sweep ran), so it verifies again
		p.set.set(setting.OIDCRotationGrace, 3600)
		if !verifies(old) {
			t.Fatalf("%s: lengthening the grace did not bring the key back", alg)
		}
		if ks := p.keys(string(alg)); ks[0].ID != old || ks[0].RetireAt != p.clk.Now().Unix()-200+3600 {
			t.Fatalf("%s: listed retire_at %+v", alg, ks)
		}
		// once the sweep deleted it (grace over under the setting then), it stays gone
		p.set.set(setting.OIDCRotationGrace, 60)
		if err := p.m.Sweep(p.ctx); err != nil {
			t.Fatal(err)
		}
		p.set.set(setting.OIDCRotationGrace, 3600)
		if verifies(old) {
			t.Fatalf("%s: a key the sweep deleted came back", alg)
		}
		p.set.set(setting.OIDCRotationGrace, 600)
	}
}

// Rotating also deletes the keys whose grace is over.
func TestOIDCRotateSweepsExpiredKeys(t *testing.T) {
	p := newProvider(t)
	p.rotate(oidc.RS256)
	p.clk.Advance(time.Hour)
	p.rotate(oidc.RS256)
	var n int
	_ = p.m.Store.Read(p.ctx, func(r Repo) error { ks, err := r.ListOIDCKeys(); n = len(ks); return err })
	if n != 4 { // EdDSA, ES256, and RS256 current + the one rotated out just now
		t.Errorf("%d keys stored, want 4: the first RS256 key is deleted", n)
	}
	if got := len(p.keys("RS256")); got != 2 {
		t.Errorf("RS256 keys listed: %d, want the current and the one rotated out just now", got)
	}
}
