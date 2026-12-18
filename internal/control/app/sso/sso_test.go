package sso

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
	dsso "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/sso"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time           { return c.t }
func (c *fixedClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

type fakePasswords struct{}

func (fakePasswords) Hash(pw string) (string, error) { return "hash:" + pw, nil }
func (fakePasswords) Verify(hash, pw string) bool    { return hash == "hash:"+pw }

type fakeSealer struct{}

func (fakeSealer) Seal(_ port.Binding, p []byte) ([]byte, error) {
	return append([]byte(nil), p...), nil
}
func (fakeSealer) Open(_ port.Binding, s []byte) ([]byte, error) {
	return append([]byte(nil), s...), nil
}

type fakeKeyGen struct{}

func (fakeKeyGen) Generate(alg oidc.Alg) (crypto.Signer, error) {
	switch alg {
	case oidc.EdDSA:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	case oidc.ES256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case oidc.RS256:
		return rsa.GenerateKey(rand.Reader, 2048)
	default:
		return nil, errors.New("unsupported alg")
	}
}

type memSSORepo struct {
	mu          sync.Mutex
	accounts    map[string]dsso.Account
	sessions    map[string]dsso.Session
	keys        map[string]port.SSOKey
	verifyKeys  []port.SSOVerifyKey
	oidcKeys    map[string]port.SSOOIDCKey
	oidcClients map[string]port.SSOOIDCClient
	oidcCodes   map[string]port.SSOOIDCCode
}

func newMemSSORepo() *memSSORepo {
	return &memSSORepo{
		accounts:    map[string]dsso.Account{},
		sessions:    map[string]dsso.Session{},
		keys:        map[string]port.SSOKey{},
		oidcKeys:    map[string]port.SSOOIDCKey{},
		oidcClients: map[string]port.SSOOIDCClient{},
		oidcCodes:   map[string]port.SSOOIDCCode{},
	}
}

func (r *memSSORepo) Read(_ context.Context, fn func(Repo) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return fn(r)
}
func (r *memSSORepo) Write(_ context.Context, fn func(Repo) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return fn(r)
}
func (r *memSSORepo) SSOAccountGet(u string) (dsso.Account, bool, error) {
	a, ok := r.accounts[u]
	return a, ok, nil
}
func (r *memSSORepo) SSOAccountPut(a dsso.Account) error { r.accounts[a.Username] = a; return nil }
func (r *memSSORepo) SSOAccountList() ([]dsso.Account, error) {
	out := make([]dsso.Account, 0, len(r.accounts))
	for _, a := range r.accounts {
		out = append(out, a)
	}
	return out, nil
}
func (r *memSSORepo) SSOAccountDelete(u string) error { delete(r.accounts, u); return nil }
func (r *memSSORepo) SSOSessionGet(h string) (dsso.Session, bool, error) {
	s, ok := r.sessions[h]
	return s, ok, nil
}
func (r *memSSORepo) SSOSessionPut(s dsso.Session) error { r.sessions[s.IDHash] = s; return nil }
func (r *memSSORepo) SSOSessionDelete(h string) error    { delete(r.sessions, h); return nil }
func (r *memSSORepo) SSOSessionList() ([]dsso.Session, error) {
	out := make([]dsso.Session, 0, len(r.sessions))
	for _, s := range r.sessions {
		out = append(out, s)
	}
	return out, nil
}
func (r *memSSORepo) SSOSessionSweep(now int64) (int64, error) {
	var n int64
	for k, s := range r.sessions {
		if s.ExpiresAt <= now {
			delete(r.sessions, k)
			n++
		}
	}
	return n, nil
}
func (r *memSSORepo) SSOKeyList() ([]port.SSOKey, error) {
	out := make([]port.SSOKey, 0, len(r.keys))
	for _, k := range r.keys {
		out = append(out, k)
	}
	return out, nil
}
func (r *memSSORepo) SSOKeyPut(k port.SSOKey) error {
	r.keys[k.ID] = k
	return nil
}
func (r *memSSORepo) SSOKeyRetire(id string, at int64) error {
	k, ok := r.keys[id]
	if ok {
		k.RetiredAt = at
		r.keys[id] = k
	}
	return nil
}
func (r *memSSORepo) SSOVerifyKeyReplaceAll(keys []port.SSOVerifyKey) error {
	r.verifyKeys = append([]port.SSOVerifyKey(nil), keys...)
	return nil
}
func (r *memSSORepo) SSOVerifyKeyList() ([]port.SSOVerifyKey, error) {
	return append([]port.SSOVerifyKey(nil), r.verifyKeys...), nil
}
func (r *memSSORepo) ListSSOOIDCKeys() ([]port.SSOOIDCKey, error) {
	out := make([]port.SSOOIDCKey, 0, len(r.oidcKeys))
	for _, k := range r.oidcKeys {
		out = append(out, k)
	}
	return out, nil
}
func (r *memSSORepo) PutSSOOIDCKey(k port.SSOOIDCKey) error {
	r.oidcKeys[k.ID] = k
	return nil
}
func (r *memSSORepo) ListSSOOIDCClients() ([]port.SSOOIDCClient, error) {
	out := make([]port.SSOOIDCClient, 0, len(r.oidcClients))
	for _, c := range r.oidcClients {
		out = append(out, c)
	}
	return out, nil
}
func (r *memSSORepo) SSOOIDCClient(id string) (port.SSOOIDCClient, error) {
	c, ok := r.oidcClients[id]
	if !ok {
		return port.SSOOIDCClient{}, errors.New("not found")
	}
	return c, nil
}
func (r *memSSORepo) AddSSOOIDCClient(c port.SSOOIDCClient) error {
	if _, ok := r.oidcClients[c.ID]; ok {
		return errors.New("conflict")
	}
	r.oidcClients[c.ID] = c
	return nil
}
func (r *memSSORepo) DeleteSSOOIDCClient(id string) error {
	delete(r.oidcClients, id)
	return nil
}
func (r *memSSORepo) AddSSOOIDCCode(c port.SSOOIDCCode) error {
	r.oidcCodes[c.CodeSHA256] = c
	return nil
}
func (r *memSSORepo) TakeSSOOIDCCode(codeSHA256 string) (port.SSOOIDCCode, error) {
	c, ok := r.oidcCodes[codeSHA256]
	if !ok {
		return port.SSOOIDCCode{}, errors.New("not found")
	}
	delete(r.oidcCodes, codeSHA256)
	return c, nil
}
func (r *memSSORepo) PruneSSOOIDC(now, graceSeconds int64) (int64, error) {
	var n int64
	for k, c := range r.oidcCodes {
		if c.ExpiresAt <= now {
			delete(r.oidcCodes, k)
			n++
		}
	}
	for k, key := range r.oidcKeys {
		if key.RetiredAt > 0 && key.RetiredAt+graceSeconds <= now {
			delete(r.oidcKeys, k)
			n++
		}
	}
	return n, nil
}

func newTestModule(clk *fixedClock) (*Module, *memSSORepo) {
	repo := newMemSSORepo()
	idgen := ids.Random{Clock: clk}
	m := &Module{
		Env:       module.Env{Clock: clk, IDs: idgen},
		Store:     repo,
		Passwords: fakePasswords{},
		Sealer:    fakeSealer{},
		KeyGen:    fakeKeyGen{},
		Issuer:    "https://ctl.example",
	}
	return m, repo
}

func TestSSOLoginTicketKeyRotationAndOfflineVerify(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1700000000, 0)}
	m, _ := newTestModule(clk)
	ctx := context.Background()

	if _, err := m.CreateAccount(ctx, "bizuser", "Biz User", "biz@example.com", "short", nil); err == nil {
		t.Fatal("expected short password rejection")
	}
	if _, err := m.CreateAccount(ctx, "bizuser", "Biz User", "biz@example.com", "correct-horse-battery", []string{"engineering"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateAccount(ctx, "bizuser", "Dup", "", "correct-horse-battery", nil); err == nil {
		t.Fatal("expected duplicate account conflict")
	}

	tok, acct, err := m.Login(ctx, "bizuser", "correct-horse-battery")
	if err != nil || tok == "" || acct.Username != "bizuser" {
		t.Fatalf("Login: %v", err)
	}
	ticket1, err := m.IssueTicket(ctx, tok)
	if err != nil || ticket1 == "" {
		t.Fatalf("IssueTicket: %v", err)
	}
	verified, err := m.VerifyForwardAuth(ctx, "", ticket1, []string{"engineering"})
	if err != nil || verified.Sub != "bizuser" {
		t.Fatalf("VerifyForwardAuth: %+v %v", verified, err)
	}
	if _, err := m.VerifyForwardAuth(ctx, "", ticket1, []string{"finance"}); !errors.Is(err, ErrGroupDenied) {
		t.Fatalf("expected ErrGroupDenied for finance, got %v", err)
	}

	// Rotate key and ensure old ticket still verifies during grace.
	newKID, err := m.RotateTicketKey(ctx)
	if err != nil || newKID == "" {
		t.Fatalf("RotateTicketKey: %v", err)
	}
	if _, err := m.VerifyForwardAuth(ctx, "", ticket1, []string{"engineering"}); err != nil {
		t.Fatalf("old ticket after rotation: %v", err)
	}
	ticket2, err := m.IssueTicket(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}

	// Sync public keys to a separate spoke-like module and verify offline.
	pubKeys, err := m.PublicTicketKeys(ctx)
	if err != nil || len(pubKeys) < 2 {
		t.Fatalf("PublicTicketKeys: %v len=%d", err, len(pubKeys))
	}
	spoke, _ := newTestModule(clk)
	if err := spoke.SyncVerifyKeys(ctx, pubKeys); err != nil {
		t.Fatal(err)
	}
	if got, err := spoke.VerifyForwardAuth(ctx, "", ticket2, []string{"engineering"}); err != nil || got.Sub != "bizuser" {
		t.Fatalf("spoke offline verify: %+v %v", got, err)
	}

	if err := m.Logout(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Authenticate(ctx, tok); err == nil {
		t.Fatal("expected logged-out session failure")
	}
}

func TestSSOLoginLockout(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1700000000, 0)}
	m, _ := newTestModule(clk)
	ctx := context.Background()

	if _, err := m.CreateAccount(ctx, "alice", "Alice", "a@example.com", "correct-horse-battery", nil); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if _, _, err := m.Login(ctx, "alice", "wrong-password-123"); err == nil {
			t.Fatal("expected login failure")
		}
	}
	if _, _, err := m.Login(ctx, "alice", "correct-horse-battery"); err == nil {
		t.Fatal("expected lockout even with valid password")
	}
	clk.Advance(16 * time.Minute)
	if _, _, err := m.Login(ctx, "alice", "correct-horse-battery"); err != nil {
		t.Fatalf("expected login to succeed after lockout window: %v", err)
	}
}

func TestSSOOIDCPKCEAndUserInfo(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1700000000, 0)}
	m, repo := newTestModule(clk)
	ctx := context.Background()

	if _, err := m.CreateAccount(ctx, "komari_user", "Komari User", "k@example.com", "correct-horse-battery", []string{"ops"}); err != nil {
		t.Fatal(err)
	}
	sessTok, _, err := m.Login(ctx, "komari_user", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.AddSSOOIDCClient(port.SSOOIDCClient{
		ID:           "komari",
		SignAlg:      "EdDSA",
		RedirectURIs: []string{"https://komari.example/callback"},
		CreatedBy:    "admin",
		CreatedAt:    clk.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authRes, err := m.OIDCAuthorize(ctx, sessTok, api.OIDCAuthorizeParams{
		ClientID:            "komari",
		RedirectURI:         "https://komari.example/callback",
		Scope:               "openid profile email groups",
		State:               "st1",
		Nonce:               "nn1",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatalf("OIDCAuthorize: %v", err)
	}
	u, err := url.Parse(authRes.Location)
	if err != nil {
		t.Fatal(err)
	}
	code := u.Query().Get("code")
	if code == "" || u.Query().Get("state") != "st1" {
		t.Fatalf("unexpected redirect: %s", authRes.Location)
	}

	tokRes, err := m.OIDCToken(ctx, api.OIDCTokenParams{
		GrantType:    "authorization_code",
		Code:         code,
		RedirectURI:  "https://komari.example/callback",
		ClientID:     "komari",
		CodeVerifier: verifier,
	})
	if err != nil || tokRes.AccessToken == "" || tokRes.IDToken == "" {
		t.Fatalf("OIDCToken: %+v %v", tokRes, err)
	}
	info, err := m.OIDCUserInfo(ctx, tokRes.AccessToken)
	if err != nil || info.Sub != "komari_user" || info.Email != "k@example.com" || len(info.Groups) != 1 || info.Groups[0] != "ops" {
		t.Fatalf("OIDCUserInfo: %+v %v", info, err)
	}
}
