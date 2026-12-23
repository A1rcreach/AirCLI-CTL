package sso

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

const (
	oidcCodeTTL   = 5 * time.Minute
	oidcTokenTTL  = time.Hour
	oidcIDTokenTT = time.Hour
)

func (m *Module) requireIssuer() error {
	if m.Issuer == "" {
		return fault.User(fault.Unsupported, "err.detail.sso.oidc_issuer_is_not_configured", nil, "oidc issuer is not configured")
	}
	return nil
}

func oidcBinding(id, alg string) port.Binding {
	return port.Binding{Table: "sso_oidc_keys", Row: id, Purpose: alg}
}

func (m *Module) ensureOIDCKeys(ctx context.Context) error {
	if m.KeyGen == nil || m.Sealer == nil {
		return nil
	}
	var ks []port.SSOOIDCKey
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		ks, err = r.ListSSOOIDCKeys()
		return err
	}); err != nil {
		return err
	}
	for _, alg := range oidc.Algs {
		var cur port.SSOOIDCKey
		for _, k := range ks {
			if k.Alg == string(alg) && k.RetiredAt == 0 {
				cur = k
				break
			}
		}
		if cur.ID == "" {
			rec, key, err := m.newOIDCKey(alg)
			if err != nil {
				return err
			}
			if err := m.Store.Write(ctx, func(r Repo) error { return r.PutSSOOIDCKey(rec) }); err != nil {
				return err
			}
			m.cacheOIDCKey(key)
		} else {
			if _, err := m.openOIDCKey(cur); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Module) newOIDCKey(alg oidc.Alg) (port.SSOOIDCKey, oidc.Key, error) {
	signer, err := m.KeyGen.Generate(alg)
	if err != nil {
		return port.SSOOIDCKey{}, oidc.Key{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return port.SSOOIDCKey{}, oidc.Key{}, err
	}
	defer clear(der)
	pub, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return port.SSOOIDCKey{}, oidc.Key{}, err
	}
	k, err := oidc.NewKey(m.Env.IDs.New(), alg, signer)
	if err != nil {
		return port.SSOOIDCKey{}, oidc.Key{}, err
	}
	sealed, err := m.Sealer.Seal(oidcBinding(k.ID, string(alg)), der)
	if err != nil {
		return port.SSOOIDCKey{}, oidc.Key{}, err
	}
	return port.SSOOIDCKey{ID: k.ID, Alg: string(alg), Sealed: sealed, Public: pub, CreatedAt: m.now()}, k, nil
}

func (m *Module) cacheOIDCKey(k oidc.Key) {
	if m.oidcKeys == nil {
		m.oidcKeys = map[string]oidc.Key{}
	}
	m.oidcKeys[k.ID] = k
}

func (m *Module) openOIDCKey(rec port.SSOOIDCKey) (oidc.Key, error) {
	if k, ok := m.oidcKeys[rec.ID]; ok {
		return k, nil
	}
	der, err := m.Sealer.Open(oidcBinding(rec.ID, rec.Alg), rec.Sealed)
	if err != nil {
		return oidc.Key{}, err
	}
	defer clear(der)
	k, err := oidc.ParseKey(rec.ID, oidc.Alg(rec.Alg), der)
	if err != nil {
		return oidc.Key{}, err
	}
	m.cacheOIDCKey(k)
	return k, nil
}

func (m *Module) currentOIDCKey(ctx context.Context, alg oidc.Alg) (oidc.Key, error) {
	m.oidcMu.Lock()
	defer m.oidcMu.Unlock()
	if err := m.ensureOIDCKeys(ctx); err != nil {
		return oidc.Key{}, err
	}
	var ks []port.SSOOIDCKey
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		ks, err = r.ListSSOOIDCKeys()
		return err
	}); err != nil {
		return oidc.Key{}, err
	}
	for _, k := range ks {
		if k.Alg == string(alg) && k.RetiredAt == 0 {
			return m.openOIDCKey(k)
		}
	}
	return oidc.Key{}, fault.User(fault.Internal, "err.detail.sso.no_active_oidc_signing_key_for", map[string]string{"value": fmt.Sprint(alg)}, "no active oidc signing key for %s", alg)
}

// OIDCDiscovery returns the OpenID Connect discovery document for the isolated SSO provider.
func (m *Module) OIDCDiscovery() (api.OIDCDiscovery, error) {
	if err := m.requireIssuer(); err != nil {
		return api.OIDCDiscovery{}, err
	}
	d := oidc.Describe(m.Issuer, oidc.Endpoints{
		Authorize: api.OIDCPathAuthorize,
		Token:     api.OIDCPathToken,
		UserInfo:  api.OIDCPathUserInfo,
		JWKS:      api.OIDCPathJWKS,
	})
	return api.OIDCDiscovery{
		Issuer:                d.Issuer,
		AuthorizationEndpoint: d.AuthorizationEndpoint,
		TokenEndpoint:         d.TokenEndpoint,
		UserInfoEndpoint:      d.UserInfoEndpoint,
		JWKSURI:               d.JWKSURI,
		ResponseTypes:         d.ResponseTypes,
		GrantTypes:            d.GrantTypes,
		SubjectTypes:          d.SubjectTypes,
		SigningAlgs:           d.SigningAlgs,
		TokenAuthMethods:      d.TokenAuthMethods,
		CodeChallengeMethods:  d.CodeChallengeMethods,
		Scopes:                d.Scopes,
	}, nil
}

// OIDCJWKS returns the live public key set of the isolated SSO OIDC provider.
func (m *Module) OIDCJWKS(ctx context.Context) (api.JWKSet, error) {
	if err := m.requireIssuer(); err != nil {
		return api.JWKSet{}, err
	}
	m.oidcMu.Lock()
	_ = m.ensureOIDCKeys(ctx)
	m.oidcMu.Unlock()

	now := m.now()
	var ks []port.SSOOIDCKey
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		ks, err = r.ListSSOOIDCKeys()
		return err
	}); err != nil {
		return api.JWKSet{}, err
	}
	out := api.JWKSet{Keys: []api.JWK{}}
	for _, k := range ks {
		if k.RetiredAt > 0 && k.RetiredAt+m.graceSeconds(ctx) <= now {
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(k.Public)
		if err != nil {
			continue
		}
		j := oidc.PublicJWK(k.ID, oidc.PublicKey{Alg: oidc.Alg(k.Alg), Key: pub})
		out.Keys = append(out.Keys, api.JWK{Kty: j.Kty, Crv: j.Crv, X: j.X, Y: j.Y, N: j.N, E: j.E, Kid: j.Kid, Alg: j.Alg, Use: j.Use})
	}
	return out, nil
}

// OIDCAuthorize validates an SSO session + PKCE S256 request and returns the redirect URL with code.
func (m *Module) OIDCAuthorize(ctx context.Context, sessionToken string, p api.OIDCAuthorizeParams) (api.OIDCAuthorizeResult, error) {
	if err := m.requireIssuer(); err != nil {
		return api.OIDCAuthorizeResult{}, err
	}
	sess, err := m.Authenticate(ctx, sessionToken)
	if err != nil {
		return api.OIDCAuthorizeResult{}, err
	}
	if p.CodeChallengeMethod != "S256" || p.CodeChallenge == "" {
		return api.OIDCAuthorizeResult{}, fault.User(fault.Invalid, "err.detail.sso.pkce_s256_code_challenge_required", nil, "PKCE S256 code_challenge required")
	}
	var cl port.SSOOIDCClient
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		cl, err = r.SSOOIDCClient(p.ClientID)
		return err
	}); err != nil {
		return api.OIDCAuthorizeResult{}, err
	}
	if !slices.Contains(cl.RedirectURIs, p.RedirectURI) {
		return api.OIDCAuthorizeResult{}, fault.User(fault.Invalid, "err.detail.sso.unregistered_redirect_uri", nil, "unregistered redirect_uri")
	}
	rawCode := hex.EncodeToString(m.Env.IDs.Secret(24))
	rec := port.SSOOIDCCode{
		CodeSHA256:  sha256hex.Sum([]byte(rawCode)),
		Client:      cl.ID,
		Username:    sess.Username,
		RedirectURI: p.RedirectURI,
		Challenge:   p.CodeChallenge,
		Scope:       p.Scope,
		Nonce:       p.Nonce,
		ExpiresAt:   m.now() + int64(oidcCodeTTL.Seconds()),
	}
	if err := m.Store.Write(ctx, func(r Repo) error { return r.AddSSOOIDCCode(rec) }); err != nil {
		return api.OIDCAuthorizeResult{}, err
	}
	u, err := url.Parse(p.RedirectURI)
	if err != nil {
		return api.OIDCAuthorizeResult{}, err
	}
	q := u.Query()
	q.Set("code", rawCode)
	if p.State != "" {
		q.Set("state", p.State)
	}
	u.RawQuery = q.Encode()
	return api.OIDCAuthorizeResult{Location: u.String()}, nil
}

// OIDCToken exchanges an authorization code (+ PKCE verifier) for an SSO ID token & access token.
func (m *Module) OIDCToken(ctx context.Context, p api.OIDCTokenParams) (api.OIDCTokenResult, error) {
	if err := m.requireIssuer(); err != nil {
		return api.OIDCTokenResult{}, err
	}
	if p.GrantType != oidc.GrantCode {
		return api.OIDCTokenResult{}, fault.User(fault.Invalid, "err.detail.sso.only_authorization_code_grant_is_supported", nil, "only authorization_code grant is supported")
	}
	var cl port.SSOOIDCClient
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		cl, err = r.SSOOIDCClient(p.ClientID)
		return err
	}); err != nil {
		return api.OIDCTokenResult{}, fault.User(fault.Denied, "err.detail.sso.invalid_client", nil, "invalid client")
	}
	if cl.SecretSHA256 != "" {
		h := sha256hex.Sum([]byte(p.ClientSecret))
		if subtle.ConstantTimeCompare([]byte(h), []byte(cl.SecretSHA256)) != 1 {
			return api.OIDCTokenResult{}, fault.User(fault.Denied, "err.detail.sso.invalid_client_credentials", nil, "invalid client credentials")
		}
	}
	if p.Code == "" || p.CodeVerifier == "" {
		return api.OIDCTokenResult{}, fault.User(fault.Invalid, "err.detail.sso.code_and_code_verifier_required", nil, "code and code_verifier required")
	}
	var code port.SSOOIDCCode
	if err := m.Store.Write(ctx, func(r Repo) error {
		var err error
		code, err = r.TakeSSOOIDCCode(sha256hex.Sum([]byte(p.Code)))
		return err
	}); err != nil {
		return api.OIDCTokenResult{}, fault.User(fault.Denied, "err.detail.sso.invalid_authorization_code", nil, "invalid authorization code")
	}
	now := m.now()
	if code.ExpiresAt <= now || code.Client != cl.ID || code.RedirectURI != p.RedirectURI {
		return api.OIDCTokenResult{}, fault.User(fault.Denied, "err.detail.sso.authorization_code_mismatch_or_expired", nil, "authorization code mismatch or expired")
	}
	sum := sha256.Sum256([]byte(p.CodeVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != code.Challenge {
		return api.OIDCTokenResult{}, fault.User(fault.Denied, "err.detail.sso.pkce_verification_failed", nil, "PKCE verification failed")
	}
	var acct port.SSORepo
	_ = acct
	var user struct {
		username, displayName, email string
		groups                       []string
		disabled                     bool
	}
	if err := m.Store.Read(ctx, func(r Repo) error {
		a, ok, err := r.SSOAccountGet(code.Username)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.Denied, "err.detail.identity.missing", map[string]string{"kind": "sso account", "name": ""}, "sso account not found")
		}
		user.username, user.displayName, user.email, user.groups, user.disabled = a.Username, a.DisplayName, a.Email, a.Groups, a.Disabled
		return nil
	}); err != nil {
		return api.OIDCTokenResult{}, err
	}
	if user.disabled {
		return api.OIDCTokenResult{}, fault.User(fault.Denied, "err.detail.sso.account_disabled", nil, "sso account disabled")
	}
	key, err := m.currentOIDCKey(ctx, oidc.Alg(cl.SignAlg))
	if err != nil {
		return api.OIDCTokenResult{}, err
	}
	accessClaims := map[string]any{
		"iss":   m.Issuer,
		"sub":   user.username,
		"aud":   cl.ID,
		"exp":   now + int64(oidcTokenTTL.Seconds()),
		"iat":   now,
		"scope": code.Scope,
		"use":   "sso_access",
	}
	accessTok, err := signJWTMap(key, accessClaims)
	if err != nil {
		return api.OIDCTokenResult{}, err
	}
	idClaims := map[string]any{
		"iss":                m.Issuer,
		"sub":                user.username,
		"aud":                cl.ID,
		"exp":                now + int64(oidcIDTokenTT.Seconds()),
		"iat":                now,
		"preferred_username": user.username,
		"name":               user.displayName,
		"email":              user.email,
		"groups":             user.groups,
	}
	if code.Nonce != "" {
		idClaims["nonce"] = code.Nonce
	}
	idTok, err := signJWTMap(key, idClaims)
	if err != nil {
		return api.OIDCTokenResult{}, err
	}
	return api.OIDCTokenResult{
		AccessToken: accessTok,
		TokenType:   "Bearer",
		ExpiresIn:   int64(oidcTokenTTL.Seconds()),
		IDToken:     idTok,
		Scope:       code.Scope,
	}, nil
}

// OIDCUserInfo verifies an SSO OIDC access token and returns the SSO user's claims.
func (m *Module) OIDCUserInfo(ctx context.Context, accessToken string) (api.OIDCUserInfoResult, error) {
	if err := m.requireIssuer(); err != nil {
		return api.OIDCUserInfoResult{}, err
	}
	var ks []port.SSOOIDCKey
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		ks, err = r.ListSSOOIDCKeys()
		return err
	}); err != nil {
		return api.OIDCUserInfoResult{}, err
	}
	now := m.now()
	pubs := map[string]oidc.PublicKey{}
	for _, k := range ks {
		if k.RetiredAt > 0 && k.RetiredAt+m.graceSeconds(ctx) <= now {
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(k.Public)
		if err != nil {
			continue
		}
		pubs[k.ID] = oidc.PublicKey{Alg: oidc.Alg(k.Alg), Key: pub}
	}
	claims, err := verifyJWTMap(accessToken, pubs, m.Issuer, now)
	if err != nil {
		return api.OIDCUserInfoResult{}, fault.User(fault.Denied, "err.detail.sso.invalid_access_token", nil, "%s", err.Error())
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return api.OIDCUserInfoResult{}, fault.User(fault.Denied, "err.detail.sso.missing_sub", nil, "missing sub")
	}
	var out api.OIDCUserInfoResult
	if err := m.Store.Read(ctx, func(r Repo) error {
		a, ok, err := r.SSOAccountGet(sub)
		if err != nil {
			return err
		}
		if !ok || a.Disabled {
			return fault.User(fault.Denied, "err.detail.sso.account_disabled_or_missing", nil, "sso account disabled or missing")
		}
		out = api.OIDCUserInfoResult{
			Sub:               a.Username,
			PreferredUsername: a.Username,
			Name:              a.DisplayName,
			Email:             a.Email,
			Groups:            append([]string{}, a.Groups...),
		}
		return nil
	}); err != nil {
		return api.OIDCUserInfoResult{}, err
	}
	return out, nil
}

func signJWTMap(k oidc.Key, claims map[string]any) (string, error) {
	return oidc.SignClaims(k, claims)
}

func verifyJWTMap(token string, pubs map[string]oidc.PublicKey, issuer string, now int64) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("bad jwt header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return nil, errors.New("bad jwt header json")
	}
	pk, ok := pubs[hdr.Kid]
	if !ok || string(pk.Alg) != hdr.Alg {
		return nil, errors.New("unknown signing key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("bad signature encoding")
	}
	if !oidc.VerifySig(pk, parts[0]+"."+parts[1], sig) {
		return nil, errors.New("invalid signature")
	}
	bodyRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("bad jwt body")
	}
	var claims map[string]any
	if err := json.Unmarshal(bodyRaw, &claims); err != nil {
		return nil, errors.New("bad jwt body json")
	}
	if iss, _ := claims["iss"].(string); iss != issuer {
		return nil, fmt.Errorf("issuer mismatch %q", iss)
	}
	if exp, ok := claims["exp"].(float64); !ok || int64(exp) <= now {
		return nil, errors.New("token expired")
	}
	return claims, nil
}

// ---- admin OIDC client / key Ops ----

func (m *Module) opOIDCClientList(c module.TypedCall[api.Empty]) (any, error) {
	var list []port.SSOOIDCClient
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		list, err = r.ListSSOOIDCClients()
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]api.OIDCClientInfo, 0, len(list))
	for _, cl := range list {
		out = append(out, api.OIDCClientInfo{
			ID: cl.ID, SignAlg: cl.SignAlg, Public: cl.SecretSHA256 == "",
			RedirectURIs: cl.RedirectURIs, Note: cl.Note, CreatedBy: cl.CreatedBy, CreatedAt: cl.CreatedAt,
		})
	}
	return out, nil
}

func (m *Module) opOIDCClientCreate(c module.TypedCall[api.OIDCClientCreateParams]) (any, error) {
	p := c.Params
	id := strings.TrimSpace(p.ID)
	if id == "" {
		return nil, fault.User(fault.Invalid, "err.detail.sso.client_id_required", nil, "client id required")
	}
	alg := oidc.EdDSA
	if p.SignAlg != "" {
		parsed, err := oidc.ParseAlg(p.SignAlg)
		if err != nil {
			return nil, fault.User(fault.Invalid, "err.detail.sso.unsupported_sign_alg", map[string]string{"sign_alg": fmt.Sprint(p.SignAlg)}, "unsupported sign_alg %q", p.SignAlg)
		}
		alg = parsed
	}
	for _, u := range p.RedirectURIs {
		if err := oidc.RedirectURI(u); err != nil {
			return nil, err
		}
	}
	var secret, secretHash string
	if !p.Public {
		secret = hex.EncodeToString(m.Env.IDs.Secret(24))
		secretHash = sha256hex.Sum([]byte(secret))
	}
	cl := port.SSOOIDCClient{
		ID: id, SignAlg: string(alg), SecretSHA256: secretHash,
		RedirectURIs: append([]string{}, p.RedirectURIs...), Note: p.Note,
		CreatedBy: c.Caller.User, CreatedAt: m.now(),
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.AddSSOOIDCClient(cl) }); err != nil {
		return nil, err
	}
	return api.OIDCClientCreated{ID: id, Secret: secret}, nil
}

func (m *Module) opOIDCClientDelete(c module.TypedCall[api.NameParams]) (any, error) {
	p := c.Params
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.DeleteSSOOIDCClient(p.Name) }); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.sso.oidc_deleted", "name", p.Name)}, nil
}

func (m *Module) opOIDCKeyList(c module.TypedCall[api.OIDCKeyListParams]) (any, error) {
	p := c.Params
	var ks []port.SSOOIDCKey
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		ks, err = r.ListSSOOIDCKeys()
		return err
	}); err != nil {
		return nil, err
	}
	out := []api.OIDCKeyInfo{}
	for _, k := range ks {
		if p.Alg != "" && k.Alg != p.Alg {
			continue
		}
		var retireAt int64
		if k.RetiredAt > 0 {
			retireAt = k.RetiredAt + m.graceSeconds(c.Ctx)
		}
		out = append(out, api.OIDCKeyInfo{ID: k.ID, Alg: k.Alg, Current: k.RetiredAt == 0, CreatedAt: k.CreatedAt, RetireAt: retireAt})
	}
	return out, nil
}

func (m *Module) opOIDCKeyRotate(c module.TypedCall[api.OIDCKeyRotateParams]) (any, error) {
	p := c.Params
	alg, err := oidc.ParseAlg(p.Alg)
	if err != nil {
		return nil, fault.User(fault.Invalid, "err.detail.sso.unsupported_alg", map[string]string{"alg": fmt.Sprint(p.Alg)}, "unsupported alg %q", p.Alg)
	}
	m.oidcMu.Lock()
	defer m.oidcMu.Unlock()
	rec, key, err := m.newOIDCKey(alg)
	if err != nil {
		return nil, err
	}
	now := m.now()
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		ks, err := r.ListSSOOIDCKeys()
		if err != nil {
			return err
		}
		for _, k := range ks {
			if k.Alg == string(alg) && k.RetiredAt == 0 {
				k.RetiredAt = now
				if err := r.PutSSOOIDCKey(k); err != nil {
					return err
				}
			}
		}
		return r.PutSSOOIDCKey(rec)
	}); err != nil {
		return nil, err
	}
	m.cacheOIDCKey(key)
	return api.OIDCKeyInfo{ID: rec.ID, Alg: rec.Alg, Current: true, CreatedAt: rec.CreatedAt}, nil
}
