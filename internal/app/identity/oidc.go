package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/oidc"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// OIDC is the provider setting: the issuer URL the CTL service is
// reached at ("" = the provider is off).
type OIDC struct {
	Issuer string
}

// Sealer seals a signing key's seed with systemd-creds and unseals it
// when the key must sign. The seed never reaches the database in the
// clear.
type Sealer interface {
	Encrypt(ctx context.Context, plaintext []byte) ([]byte, error)
	port.Unsealer
}

var endpoints = oidc.Endpoints{Authorize: api.OIDCPathAuthorize, Token: api.OIDCPathToken, JWKS: api.OIDCPathJWKS}

// oidcOps is the OIDC provider: discovery and JWKS (public), the
// authorization code with PKCE (an account consents through the
// console), the token endpoint (CTL service only), client registration
// and signing key rotation (admin).
func (m *Module) oidcOps() []module.OpDef {
	named := func(_ context.Context, _ access.Subject, params any) (access.Resource, error) {
		var n string
		switch p := params.(type) {
		case *api.NameParams:
			n = p.Name
		case *api.OIDCClientCreateParams:
			n = p.ID
		}
		return access.Resource{Kind: access.System, Name: "oidc-client:" + n}, nil
	}
	local, click, hold := module.Local, module.ConfirmClick, module.ConfirmHold
	return []module.OpDef{
		{Op: api.OpIdentityOIDCDiscovery, Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: m.oidcDiscovery},
		{Op: api.OpIdentityOIDCJWKS, Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: m.oidcJWKS},
		{Op: api.OpIdentityOIDCAuthorize, Class: access.PublicRead, Effect: local, Confirm: click, Resource: module.NoResource, Handler: m.oidcAuthorize},
		{Op: api.OpIdentityOIDCToken, Class: access.PublicRead, Effect: local, Confirm: click, Resource: module.NoResource, Handler: m.oidcToken},
		{Op: api.OpIdentityOIDCClientList, Class: access.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.oidcClientList},
		{Op: api.OpIdentityOIDCClientCreate, Class: access.AdminOnly, Effect: local, Confirm: hold, Resource: named, Handler: m.oidcClientCreate},
		{Op: api.OpIdentityOIDCClientDelete, Class: access.AdminOnly, Effect: local, Confirm: hold, Resource: named, Handler: m.oidcClientDelete},
		{Op: api.OpIdentityOIDCKeyList, Class: access.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.oidcKeyList},
		{Op: api.OpIdentityOIDCKeyRotate, Class: access.AdminOnly, Effect: local, Confirm: hold, Resource: module.SystemResource, Handler: m.oidcKeyRotate},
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
	return oidc.Describe(m.OIDC.Issuer, endpoints), nil
}

// publicKeys returns the verifying keys: the current one and those
// rotated out but not yet retired.
func (m *Module) publicKeys(ctx context.Context) (map[string]ed25519.PublicKey, []port.OIDCKey, error) {
	var ks []port.OIDCKey
	if err := m.Store.Read(ctx, func(r Repo) error { var err error; ks, err = r.ListOIDCKeys(); return err }); err != nil {
		return nil, nil, err
	}
	now := m.Env.Now().Unix()
	out := map[string]ed25519.PublicKey{}
	live := ks[:0]
	for _, k := range ks {
		if k.RetireAt == 0 || k.RetireAt > now {
			out[k.ID] = ed25519.PublicKey(k.Public)
			live = append(live, k)
		}
	}
	return out, live, nil
}

func (m *Module) oidcJWKS(c *module.Call) (any, error) {
	if err := m.oidcEnabled(); err != nil {
		return nil, err
	}
	_, ks, err := m.publicKeys(c.Ctx)
	set := oidc.JWKSet{Keys: []oidc.JWK{}}
	for _, k := range ks {
		set.Keys = append(set.Keys, oidc.PublicJWK(k.ID, k.Public))
	}
	return set, err
}

// newKey draws a seed, seals it and derives the key.
func (m *Module) newKey(ctx context.Context) (port.OIDCKey, oidc.Key, error) {
	seed, err := hex.DecodeString(m.Env.IDs.Token())
	if err != nil || len(seed) < ed25519.SeedSize {
		return port.OIDCKey{}, oidc.Key{}, fmt.Errorf("token source: want %d random bytes", ed25519.SeedSize)
	}
	seed = seed[:ed25519.SeedSize]
	defer clear(seed)
	k, err := oidc.NewKey(m.Env.IDs.New(), seed)
	if err != nil {
		return port.OIDCKey{}, oidc.Key{}, err
	}
	sealed, err := m.Sealer.Encrypt(ctx, seed)
	if err != nil {
		return port.OIDCKey{}, oidc.Key{}, fmt.Errorf("seal signing key: %w", err)
	}
	return port.OIDCKey{ID: k.ID, Sealed: sealed, Public: k.Public(), CreatedAt: m.Env.Now().Unix()}, k, nil
}

// signer returns the current signing key, creating the first one on
// first use. Unsealed keys stay in memory only.
func (m *Module) signer(ctx context.Context) (oidc.Key, error) {
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	var cur port.OIDCKey
	err := m.Store.Read(ctx, func(r Repo) error {
		ks, err := r.ListOIDCKeys()
		for _, k := range ks {
			if k.RetireAt == 0 {
				cur = k
			}
		}
		return err
	})
	if err != nil {
		return oidc.Key{}, err
	}
	if cur.ID == "" {
		rec, k, err := m.newKey(ctx)
		if err != nil {
			return oidc.Key{}, err
		}
		if err := m.Store.Write(ctx, func(r Repo) error { return r.PutOIDCKey(rec) }); err != nil {
			return oidc.Key{}, err
		}
		m.keys = map[string]oidc.Key{k.ID: k}
		return k, nil
	}
	if k, ok := m.keys[cur.ID]; ok {
		return k, nil
	}
	seed, err := m.Sealer.Unseal(ctx, cur.Sealed)
	if err != nil {
		return oidc.Key{}, fmt.Errorf("unseal signing key %s: %w", cur.ID, err)
	}
	defer clear(seed)
	k, err := oidc.NewKey(cur.ID, seed)
	if err != nil {
		return oidc.Key{}, err
	}
	m.keys = map[string]oidc.Key{k.ID: k}
	return k, nil
}

// oidcAuthorize issues a code to the calling account: the client and
// redirect URI must be registered, PKCE S256 is required.
func (m *Module) oidcAuthorize(c *module.Call) (any, error) {
	if err := m.oidcEnabled(); err != nil {
		return nil, err
	}
	p := c.Params.(*api.OIDCAuthorizeParams)
	if c.Subject.Internal != "" || c.Subject.User == access.Root || c.Subject.User == access.CTLService {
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
	if _, err := m.usable(c.Ctx, c.Subject.User); err != nil {
		return nil, err
	}
	code := m.Env.IDs.Token()
	rec := port.OIDCCode{CodeSHA256: tokenHash(code), Client: cl.ID, Account: c.Subject.User, RedirectURI: p.RedirectURI,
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
// RFC 6749 error code the CTL service reports.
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

// oidcToken redeems a code or client credentials. Only the CTL service
// calls it (it is the HTTP token endpoint).
func (m *Module) oidcToken(c *module.Call) (any, error) {
	if err := m.oidcEnabled(); err != nil {
		return nil, err
	}
	if !m.IsDelegate(c.Subject) {
		return nil, fault.New(fault.Denied, "only the CTL service serves the token endpoint")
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
		claims.Subject, claims.Scope = cl.Account, p.Scope
	default:
		return nil, oidcError("unsupported_grant_type")
	}
	a, err := m.usable(c.Ctx, claims.Subject)
	if err != nil {
		return nil, oidcError("invalid_grant")
	}
	claims.Role = a.Role
	k, err := m.signer(c.Ctx)
	if err != nil {
		return nil, err
	}
	res := api.OIDCTokenResult{AccessToken: oidc.Sign(k, claims), TokenType: "Bearer", ExpiresIn: int64(oidc.AccessTTL.Seconds()), Scope: claims.Scope}
	if p.GrantType == oidc.GrantCode && slices.Contains(strings.Fields(claims.Scope), "openid") {
		id := claims
		id.Audience, id.Nonce, id.Scope, id.ClientID = cl.ID, nonce, "", ""
		res.IDToken = oidc.Sign(k, id)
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
			out = append(out, api.OIDCClientInfo{ID: cl.ID, Public: cl.SecretSHA256 == "", RedirectURIs: cl.RedirectURIs,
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
	cl := port.OIDCClient{ID: p.ID, RedirectURIs: p.RedirectURIs, Account: p.Account, Note: p.Note, CreatedBy: c.Subject.User, CreatedAt: m.Env.Now().Unix()}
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

func (m *Module) oidcKeyList(c *module.Call) (any, error) {
	out := []api.OIDCKeyInfo{}
	_, ks, err := m.publicKeys(c.Ctx)
	for _, k := range ks {
		out = append(out, api.OIDCKeyInfo{ID: k.ID, Current: k.RetireAt == 0, CreatedAt: k.CreatedAt, RetireAt: k.RetireAt})
	}
	return out, err
}

// oidcKeyRotate makes a fresh key current; the previous one keeps
// verifying for oidc.RetireAfter and is then deleted by the sweep.
func (m *Module) oidcKeyRotate(c *module.Call) (any, error) {
	if err := m.oidcEnabled(); err != nil {
		return nil, err
	}
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	rec, k, err := m.newKey(c.Ctx)
	if err != nil {
		return nil, err
	}
	retire := m.Env.Now().Add(oidc.RetireAfter).Unix()
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		ks, err := r.ListOIDCKeys()
		if err != nil {
			return err
		}
		for _, old := range ks {
			if old.RetireAt == 0 {
				old.RetireAt = retire
				if err := r.PutOIDCKey(old); err != nil {
					return err
				}
			}
		}
		return r.PutOIDCKey(rec)
	}); err != nil {
		return nil, err
	}
	m.keys = map[string]oidc.Key{k.ID: k}
	return api.OIDCKeyInfo{ID: rec.ID, Current: true, CreatedAt: rec.CreatedAt}, nil
}
