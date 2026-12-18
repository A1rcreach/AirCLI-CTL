package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// OIDC is the provider setting: the issuer URL the control service is
// reached at ("" = the provider is off).
type OIDC struct {
	Issuer string
}

var endpoints = oidc.Endpoints{Authorize: api.OIDCPathAuthorize, Token: api.OIDCPathToken, JWKS: api.OIDCPathJWKS}

// oidcOps is the OIDC provider: discovery and JWKS (public), the
// authorization code with PKCE (an account consents through the
// console), the token endpoint (control service only), client registration
// and signing key rotation (admin).
func (m *Module) oidcOps() []module.OpDef {
	named := func(_ context.Context, _ module.Caller, params any) (policy.Resource, error) {
		var n string
		switch p := params.(type) {
		case *api.NameParams:
			n = p.Name
		case *api.OIDCClientCreateParams:
			n = p.ID
		}
		return policy.Resource{Kind: policy.System, Name: "oidc-client:" + n}, nil
	}
	local, standard, critical := module.Write, api.ConfirmStandard, api.ConfirmCritical
	return []module.OpDef{
		{Op: api.OpIdentityOIDCDiscovery, Class: policy.Anonymous, Effect: module.Read, Resource: module.NoResource, Handler: m.oidcDiscovery},
		{Op: api.OpIdentityOIDCJWKS, Class: policy.Anonymous, Effect: module.Read, Resource: module.NoResource, Handler: m.oidcJWKS},
		{Op: api.OpIdentityOIDCAuthorize, Class: policy.Self, Effect: local, Confirm: standard, Resource: module.NoResource, Handler: m.oidcAuthorize},
		{Op: api.OpIdentityOIDCToken, Class: policy.Anonymous, Effect: local, Confirm: standard, Resource: module.NoResource, Handler: m.oidcToken},
		{Op: api.OpIdentityOIDCClientList, Class: policy.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.oidcClientList},
		{Op: api.OpIdentityOIDCClientCreate, Class: policy.AdminOnly, Effect: local, Confirm: critical, Resource: named, Handler: m.oidcClientCreate},
		{Op: api.OpIdentityOIDCClientDelete, Class: policy.AdminOnly, Effect: local, Confirm: critical, Resource: named, Handler: m.oidcClientDelete},
		{Op: api.OpIdentityOIDCKeyList, Class: policy.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.oidcKeyList},
		{Op: api.OpIdentityOIDCKeyRotate, Class: policy.AdminOnly, Effect: local, Confirm: critical, Resource: module.SystemResource, Handler: m.oidcKeyRotate},
	}
}

func (m *Module) oidcEnabled() error {
	if m.OIDC.Issuer == "" {
		return fault.New(fault.Unsupported, "the OIDC provider is not configured (web.oidc_issuer)")
	}
	return nil
}

func (m *Module) oidcDiscovery(*module.Call) (any, error) {
	if err := m.oidcEnabled(); err != nil {
		return nil, err
	}
	return api.OIDCDiscovery(oidc.Describe(m.OIDC.Issuer, endpoints)), nil
}

// SettingReader reads a run-time setting (app/setting); every
// question reads the current value, so a change is in force at once.
type SettingReader interface {
	Int(ctx context.Context, key setting.Key) (int64, error)
}

// keyGrace is how long a rotated-out key keeps verifying, as of now.
func (m *Module) keyGrace(ctx context.Context) (int64, error) {
	return m.Values.Int(ctx, OIDCRotationGrace)
}

// live reports whether a key verifies at now: the current key of its
// algorithm always, a rotated-out one while its grace (the current
// setting, counted from the moment it was rotated out) lasts. Nothing
// is stored about the end of the grace, so shortening it ends it for
// keys already rotated out and lengthening it brings back the keys the
// sweep has not deleted yet.
func live(k port.OIDCKey, grace, now int64) bool { return k.RetiredAt == 0 || k.RetiredAt+grace > now }

// liveKeys returns the keys that verify now, oldest first.
func (m *Module) liveKeys(ctx context.Context) ([]port.OIDCKey, error) {
	grace, err := m.keyGrace(ctx)
	if err != nil {
		return nil, err
	}
	var ks []port.OIDCKey
	if err := m.Store.Read(ctx, func(r Repo) error { var err error; ks, err = r.ListOIDCKeys(); return err }); err != nil {
		return nil, err
	}
	now := m.Env.Now().Unix()
	out := ks[:0]
	for _, k := range ks {
		if live(k, grace, now) {
			out = append(out, k)
		}
	}
	return out, nil
}

// publicKeys returns the verifying keys by kid, with the records.
func (m *Module) publicKeys(ctx context.Context) (map[string]oidc.PublicKey, []port.OIDCKey, error) {
	ks, err := m.liveKeys(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := map[string]oidc.PublicKey{}
	for _, k := range ks {
		pub, err := publicOf(k)
		if err != nil {
			return nil, nil, fmt.Errorf("signing key %s: %w", k.ID, err)
		}
		out[k.ID] = pub
	}
	return out, ks, nil
}

func publicOf(k port.OIDCKey) (oidc.PublicKey, error) {
	alg, err := oidc.ParseAlg(k.Alg)
	if err != nil {
		return oidc.PublicKey{}, err
	}
	return oidc.ParsePublic(alg, k.Public)
}

func (m *Module) oidcJWKS(c *module.Call) (any, error) {
	if err := m.oidcEnabled(); err != nil {
		return nil, err
	}
	keys, ks, err := m.publicKeys(c.Ctx)
	if err != nil {
		return nil, err
	}
	set := api.JWKSet{Keys: []api.JWK{}}
	for _, k := range ks {
		set.Keys = append(set.Keys, api.JWK(oidc.PublicJWK(k.ID, keys[k.ID])))
	}
	return set, nil
}

// newKey draws a key pair of alg and seals its private half (PKCS #8)
// with systemd-creds; the plaintext never leaves this function except in
// the returned Key (memory only).
func (m *Module) newKey(ctx context.Context, alg oidc.Alg) (port.OIDCKey, oidc.Key, error) {
	s, err := m.KeyGen.Generate(alg)
	if err != nil {
		return port.OIDCKey{}, oidc.Key{}, fmt.Errorf("generate %s signing key: %w", alg, err)
	}
	k, err := oidc.NewKey(m.Env.IDs.New(), alg, s)
	if err != nil {
		return port.OIDCKey{}, oidc.Key{}, err
	}
	der, err := k.Marshal()
	if err != nil {
		return port.OIDCKey{}, oidc.Key{}, err
	}
	defer clear(der)
	sealed, err := m.Sealer.Seal(keyBinding(k.ID, alg), der)
	if err != nil {
		return port.OIDCKey{}, oidc.Key{}, fmt.Errorf("seal signing key: %w", err)
	}
	pub, err := k.Public().Marshal()
	if err != nil {
		return port.OIDCKey{}, oidc.Key{}, err
	}
	return port.OIDCKey{ID: k.ID, Alg: string(alg), Sealed: sealed, Public: pub, CreatedAt: m.Env.Now().Unix()}, k, nil
}

// keyBinding is where a signing key's sealed private key lives: its row
// of identity_oidc_keys and its algorithm.
func keyBinding(kid string, alg oidc.Alg) port.Binding {
	return port.Binding{Table: "identity_oidc_keys", Row: kid, Purpose: string(alg)}
}

// current returns the current key of alg (zero ID: none yet).
func current(ks []port.OIDCKey, alg oidc.Alg) port.OIDCKey {
	for _, k := range ks {
		if k.Alg == string(alg) && k.RetiredAt == 0 {
			return k
		}
	}
	return port.OIDCKey{}
}

// ensureKeys creates the current key of every algorithm that has none
// (the JWK set lists all three from the start). m.keyMu is held.
func (m *Module) ensureKeys(ctx context.Context) error {
	var ks []port.OIDCKey
	if err := m.Store.Read(ctx, func(r Repo) error { var err error; ks, err = r.ListOIDCKeys(); return err }); err != nil {
		return err
	}
	for _, alg := range oidc.Algs {
		if current(ks, alg).ID != "" {
			continue
		}
		rec, k, err := m.newKey(ctx, alg)
		if err != nil {
			return err
		}
		if err := m.Store.Write(ctx, func(r Repo) error { return r.PutOIDCKey(rec) }); err != nil {
			return err
		}
		m.remember(k)
	}
	return nil
}

// remember keeps an unsealed key in memory. m.keyMu is held.
func (m *Module) remember(k oidc.Key) {
	if m.keys == nil {
		m.keys = map[string]oidc.Key{}
	}
	m.keys[k.ID] = k
}

// signer returns the current signing key of alg (creating the keys that
// are missing). Unsealed keys stay in memory only.
func (m *Module) signer(ctx context.Context, alg oidc.Alg) (oidc.Key, error) {
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	if err := m.ensureKeys(ctx); err != nil {
		return oidc.Key{}, err
	}
	var ks []port.OIDCKey
	if err := m.Store.Read(ctx, func(r Repo) error { var err error; ks, err = r.ListOIDCKeys(); return err }); err != nil {
		return oidc.Key{}, err
	}
	cur := current(ks, alg)
	if k, ok := m.keys[cur.ID]; ok {
		return k, nil
	}
	der, err := m.Sealer.Open(keyBinding(cur.ID, alg), cur.Sealed)
	if err != nil {
		return oidc.Key{}, fmt.Errorf("unseal signing key %s: %w", cur.ID, err)
	}
	defer clear(der)
	k, err := oidc.ParseKey(cur.ID, alg, der)
	if err != nil {
		return oidc.Key{}, err
	}
	m.remember(k)
	return k, nil
}

// oidcAuthorize issues a code to the calling account: the client and
// redirect URI must be registered, PKCE S256 is required.
func (m *Module) oidcAuthorize(c *module.Call) (any, error) {
	if err := m.oidcEnabled(); err != nil {
		return nil, err
	}
	p := c.Params.(*api.OIDCAuthorizeParams)
	if c.Caller.User == "" || c.Caller.User == did.Root {
		return nil, fault.New(fault.Denied, "only an account of the account store can authorize a client")
	}
	if p.CodeChallengeMethod != "S256" || len(p.CodeChallenge) != 43 {
		return nil, fault.New(fault.Invalid, "PKCE with code_challenge_method S256 is required")
	}
	if len(p.State) > 512 || len(p.Nonce) > 512 || len(p.Scope) > 256 {
		return nil, fault.New(fault.Invalid, "state, nonce or scope too long")
	}
	var cl port.OIDCClient
	err := m.Store.Read(c.Ctx, func(r Repo) error { var err error; cl, err = r.OIDCClient(p.ClientID); return err })
	if err != nil {
		return nil, fault.New(fault.Invalid, "unknown client %q", p.ClientID)
	}
	if !slices.Contains(cl.RedirectURIs, p.RedirectURI) {
		return nil, fault.New(fault.Invalid, "redirect_uri is not registered for client %s", p.ClientID)
	}
	if _, err := m.usable(c.Ctx, c.Caller.User); err != nil {
		return nil, err
	}
	code := m.Env.IDs.Token()
	rec := port.OIDCCode{CodeSHA256: tokenHash(code), Client: cl.ID, Account: c.Caller.User, RedirectURI: p.RedirectURI,
		Challenge: p.CodeChallenge, Scope: p.Scope, Nonce: p.Nonce, ExpiresAt: m.Env.Now().Add(oidc.CodeTTL).Unix()}
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.AddOIDCCode(rec) }); err != nil {
		return nil, err
	}
	u, _ := url.Parse(p.RedirectURI)
	q := u.Query()
	q.Set("code", code)
	if p.State != "" {
		q.Set("state", p.State)
	}
	q.Set("iss", m.OIDC.Issuer)
	u.RawQuery = q.Encode()
	return api.OIDCAuthorizeResult{Location: u.String()}, nil
}

// oidcError is a token endpoint refusal; its message starts with the
// RFC 6749 error code the control service reports.
func oidcError(code string) error { return fault.New(fault.Denied, "%s", code) }

// client authenticates a client at the token endpoint.
func (m *Module) client(ctx context.Context, id, secret string) (port.OIDCClient, error) {
	var cl port.OIDCClient
	err := m.Store.Read(ctx, func(r Repo) error { var err error; cl, err = r.OIDCClient(id); return err })
	if err != nil {
		return cl, oidcError("invalid_client")
	}
	if cl.SecretSHA256 != "" && subtle.ConstantTimeCompare([]byte(tokenHash(secret)), []byte(cl.SecretSHA256)) != 1 {
		return cl, oidcError("invalid_client")
	}
	return cl, nil
}

// oidcToken redeems a code or client credentials. Only the control service
// calls it (it is the HTTP token endpoint).
func (m *Module) oidcToken(c *module.Call) (any, error) {
	if err := m.oidcEnabled(); err != nil {
		return nil, err
	}
	if c.Caller.User != "" || !strings.HasPrefix(c.Caller.Via, ViaWeb) {
		return nil, fault.New(fault.Denied, "only the web console serves the token endpoint")
	}
	p := c.Params.(*api.OIDCTokenParams)
	cl, err := m.client(c.Ctx, p.ClientID, p.ClientSecret)
	if err != nil {
		return nil, err
	}
	now := m.Env.Now()
	claims := oidc.Claims{Issuer: m.OIDC.Issuer, Audience: oidc.Audience, IssuedAt: now.Unix(), Expiry: now.Add(oidc.AccessTTL).Unix(), ClientID: cl.ID}
	var nonce string
	switch p.GrantType {
	case oidc.GrantCode:
		var code port.OIDCCode
		err := m.Store.Write(c.Ctx, func(r Repo) error { var err error; code, err = r.TakeOIDCCode(tokenHash(p.Code)); return err })
		if errors.Is(err, fault.NotFound) || (err == nil && (code.Client != cl.ID || code.RedirectURI != p.RedirectURI ||
			code.ExpiresAt <= now.Unix() || !oidc.VerifyPKCE(code.Challenge, p.CodeVerifier))) {
			return nil, oidcError("invalid_grant")
		}
		if err != nil {
			return nil, err
		}
		claims.Subject, claims.Scope, nonce = code.Account, code.Scope, code.Nonce
	case oidc.GrantClient:
		if cl.SecretSHA256 == "" || cl.Account == "" {
			return nil, oidcError("unauthorized_client")
		}
		if len(p.Scope) > 256 {
			return nil, oidcError("invalid_scope")
		}
		scope := strings.TrimSpace(p.Scope)
		if scope == "" {
			scope = oidc.Audience
		}
		claims.Subject, claims.Scope = cl.Account, scope
	default:
		return nil, oidcError("unsupported_grant_type")
	}
	if _, err := m.usable(c.Ctx, claims.Subject); err != nil {
		return nil, oidcError("invalid_grant")
	}
	alg, err := oidc.ParseAlg(cl.SignAlg)
	if err != nil {
		return nil, fmt.Errorf("client %s: %w", cl.ID, err)
	}
	k, err := m.signer(c.Ctx, alg)
	if err != nil {
		return nil, err
	}
	access, err := oidc.Sign(k, claims)
	if err != nil {
		return nil, err
	}
	res := api.OIDCTokenResult{AccessToken: access, TokenType: "Bearer", ExpiresIn: int64(oidc.AccessTTL.Seconds()), Scope: claims.Scope}
	if p.GrantType == oidc.GrantCode && slices.Contains(strings.Fields(claims.Scope), "openid") {
		id := claims
		id.Audience, id.Nonce, id.Scope, id.ClientID = cl.ID, nonce, "", ""
		if res.IDToken, err = oidc.Sign(k, id); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// representJWT turns an access token into its account's subject: a
// current or not yet retired key signed it for this issuer, it has not
// expired, the account is enabled and its client is still registered.
func (m *Module) representJWT(ctx context.Context, token string) (port.Account, error) {
	refused := fault.New(fault.Denied, "the access token is not valid")
	if m.OIDC.Issuer == "" {
		return port.Account{}, refused
	}
	keys, _, err := m.publicKeys(ctx)
	if err != nil {
		return port.Account{}, err
	}
	cl, err := oidc.Verify(token, keys, m.OIDC.Issuer, oidc.Audience, m.Env.Now())
	if err != nil {
		return port.Account{}, refused
	}
	if !slices.Contains(strings.Fields(cl.Scope), oidc.Audience) {
		return port.Account{}, refused
	}
	if err := m.Store.Read(ctx, func(r Repo) error { _, err := r.OIDCClient(cl.ClientID); return err }); err != nil {
		return port.Account{}, refused
	}
	return m.usable(ctx, cl.Subject)
}

func (m *Module) oidcClientList(c *module.Call) (any, error) {
	out := []api.OIDCClientInfo{}
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		cs, err := r.ListOIDCClients()
		for _, cl := range cs {
			out = append(out, api.OIDCClientInfo{ID: cl.ID, SignAlg: cl.SignAlg, Public: cl.SecretSHA256 == "", RedirectURIs: cl.RedirectURIs,
				Account: cl.Account, Note: cl.Note, CreatedBy: cl.CreatedBy, CreatedAt: cl.CreatedAt})
		}
		return err
	})
	return out, err
}

func (m *Module) oidcClientCreate(c *module.Call) (any, error) {
	if err := m.oidcEnabled(); err != nil {
		return nil, err
	}
	p := c.Params.(*api.OIDCClientCreateParams)
	if err := oidc.ClientID(p.ID); err != nil {
		return nil, fault.New(fault.Invalid, "%v", err)
	}
	for _, u := range p.RedirectURIs {
		if err := oidc.RedirectURI(u); err != nil {
			return nil, fault.New(fault.Invalid, "%v", err)
		}
	}
	alg := oidc.DefaultAlg
	if p.SignAlg != "" {
		var err error
		if alg, err = oidc.ParseAlg(p.SignAlg); err != nil {
			return nil, fault.New(fault.Invalid, "%v", err)
		}
	}
	switch {
	case p.Public && p.Account != "":
		return nil, fault.New(fault.Invalid, "a public client cannot use client_credentials (no account)")
	case p.Public && len(p.RedirectURIs) == 0:
		return nil, fault.New(fault.Invalid, "a public client needs at least one redirect uri")
	case !p.Public && p.Account == "" && len(p.RedirectURIs) == 0:
		return nil, fault.New(fault.Invalid, "a client needs redirect uris, an account for client_credentials, or both")
	}
	if p.Account != "" {
		if _, err := m.usable(c.Ctx, p.Account); err != nil {
			return nil, fault.New(fault.Invalid, "account %s does not exist or is disabled", p.Account)
		}
	}
	cl := port.OIDCClient{ID: p.ID, SignAlg: string(alg), RedirectURIs: p.RedirectURIs, Account: p.Account, Note: p.Note, CreatedBy: c.Caller.User, CreatedAt: m.Env.Now().Unix()}
	var secret string
	if !p.Public {
		secret = m.Env.IDs.Token()
		cl.SecretSHA256 = tokenHash(secret)
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.AddOIDCClient(cl) }); err != nil {
		return nil, err
	}
	return api.OIDCClientCreated{ID: cl.ID, Secret: secret}, nil
}

func (m *Module) oidcClientDelete(c *module.Call) (any, error) {
	p := c.Params.(*api.NameParams)
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.DeleteOIDCClient(p.Name) }); err != nil {
		if errors.Is(err, fault.NotFound) {
			return nil, fault.New(fault.NotFound, "oidc client %s does not exist", p.Name)
		}
		return nil, err
	}
	return api.OpResult{Message: "oidc client " + p.Name + " deleted; its tokens are refused from now on"}, nil
}

// algOf reads an optional (all=true: "" allowed) algorithm parameter.
func algOf(s string, all bool) (oidc.Alg, error) {
	if s == "" && all {
		return "", nil
	}
	a, err := oidc.ParseAlg(s)
	if err != nil {
		return "", fault.New(fault.Invalid, "%v", err)
	}
	return a, nil
}

func (m *Module) oidcKeyList(c *module.Call) (any, error) {
	p := c.Params.(*api.OIDCKeyListParams)
	alg, err := algOf(p.Alg, true)
	if err != nil {
		return nil, err
	}
	grace, err := m.keyGrace(c.Ctx)
	if err != nil {
		return nil, err
	}
	ks, err := m.liveKeys(c.Ctx)
	if err != nil {
		return nil, err
	}
	out := []api.OIDCKeyInfo{}
	for _, a := range oidc.Algs {
		for _, k := range ks {
			if k.Alg != string(a) || (alg != "" && a != alg) {
				continue
			}
			info := api.OIDCKeyInfo{ID: k.ID, Alg: k.Alg, Current: k.RetiredAt == 0, CreatedAt: k.CreatedAt}
			if k.RetiredAt != 0 {
				info.RetireAt = k.RetiredAt + grace
			}
			out = append(out, info)
		}
	}
	return out, nil
}

// oidcKeyRotate makes a fresh key of one algorithm current; the previous
// key of that algorithm keeps verifying for the grace period (the keys of
// the other algorithms are untouched). Rotated-out keys whose grace is
// over are deleted with it.
func (m *Module) oidcKeyRotate(c *module.Call) (any, error) {
	if err := m.oidcEnabled(); err != nil {
		return nil, err
	}
	p := c.Params.(*api.OIDCKeyRotateParams)
	alg, err := algOf(p.Alg, false)
	if err != nil {
		return nil, err
	}
	grace, err := m.keyGrace(c.Ctx)
	if err != nil {
		return nil, err
	}
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	rec, k, err := m.newKey(c.Ctx, alg)
	if err != nil {
		return nil, err
	}
	now := m.Env.Now().Unix()
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		ks, err := r.ListOIDCKeys()
		if err != nil {
			return err
		}
		for _, old := range ks {
			if old.Alg == string(alg) && old.RetiredAt == 0 {
				old.RetiredAt = now
				if err := r.PutOIDCKey(old); err != nil {
					return err
				}
			}
		}
		if err := r.PutOIDCKey(rec); err != nil {
			return err
		}
		_, err = r.PruneOIDC(now, grace)
		return err
	}); err != nil {
		return nil, err
	}
	m.remember(k)
	return api.OIDCKeyInfo{ID: rec.ID, Alg: rec.Alg, Current: true, CreatedAt: rec.CreatedAt}, nil
}
