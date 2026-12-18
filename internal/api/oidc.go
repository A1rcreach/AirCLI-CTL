package api

// OIDC provider operations (sso module, strictly isolated from control-plane identity).
// Served under /sso/oidc/*; Authorization Code + PKCE S256 only.
const (
	OpSSOOIDCDiscovery Op = "sso.oidc.discovery"
	OpSSOOIDCJWKS      Op = "sso.oidc.jwks"
	OpSSOOIDCAuthorize Op = "sso.oidc.authorize"
	OpSSOOIDCToken     Op = "sso.oidc.token"
	OpSSOOIDCUserInfo  Op = "sso.oidc.userinfo"

	OpSSOOIDCClientList   Op = "sso.oidc.client.list"
	OpSSOOIDCClientCreate Op = "sso.oidc.client.create"
	OpSSOOIDCClientDelete Op = "sso.oidc.client.delete"
	OpSSOOIDCKeyList      Op = "sso.oidc.key.list"
	OpSSOOIDCKeyRotate    Op = "sso.oidc.key.rotate"
)

// HTTP endpoint paths under the issuer (served under /sso/oidc/*).
const (
	OIDCPathDiscovery = "/sso/oidc/.well-known/openid-configuration"
	OIDCPathAuthorize = "/sso/oidc/authorize"
	OIDCPathToken     = "/sso/oidc/token"
	OIDCPathUserInfo  = "/sso/oidc/userinfo"
	OIDCPathJWKS      = "/sso/oidc/jwks"
)

// OIDCAuthorizeParams is an authorization request (response_type=code;
// PKCE S256 required).
type OIDCAuthorizeParams struct {
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	Scope               string `json:"scope,omitempty"`
	State               string `json:"state,omitempty"`
	Nonce               string `json:"nonce,omitempty"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
}

// OIDCAuthorizeResult is where the browser goes next: the redirect URI
// with the code and the state.
type OIDCAuthorizeResult struct {
	Location string `json:"location"`
}

// OIDCTokenParams is a token request (RFC 6749 §4.1.3, authorization_code + PKCE S256).
type OIDCTokenParams struct {
	GrantType    string `json:"grant_type" audit:"keep"`
	Code         string `json:"code,omitempty" audit:"drop"`
	RedirectURI  string `json:"redirect_uri,omitempty" audit:"keep"`
	CodeVerifier string `json:"code_verifier,omitempty" audit:"drop"`
	ClientID     string `json:"client_id" audit:"keep"`
	ClientSecret string `json:"client_secret,omitempty" audit:"drop"`
	Scope        string `json:"scope,omitempty" audit:"keep"`
}

// OIDCTokenResult is a token response for a business SSO user.
type OIDCTokenResult struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	IDToken     string `json:"id_token,omitempty"`
	Scope       string `json:"scope,omitempty"`
}

// OIDCUserInfoResult is returned by /sso/oidc/userinfo for a valid SSO OIDC access token.
type OIDCUserInfoResult struct {
	Sub               string   `json:"sub"`
	PreferredUsername string   `json:"preferred_username"`
	Name              string   `json:"name,omitempty"`
	Email             string   `json:"email,omitempty"`
	Groups            []string `json:"groups,omitempty"`
}

// OIDCClientCreateParams registers a relying party in the isolated SSO domain.
type OIDCClientCreateParams struct {
	ID           string   `json:"id"`
	SignAlg      string   `json:"sign_alg,omitempty"`
	RedirectURIs []string `json:"redirect_uris,omitempty"`
	Public       bool     `json:"public,omitempty"`
	Note         string   `json:"note,omitempty"`
}

// OIDCClientCreated is a registered client and its secret, shown once
// ("" for a public client).
type OIDCClientCreated struct {
	ID     string `json:"id"`
	Secret string `json:"secret,omitempty"`
}

// OIDCClientInfo is a client as listed (never its secret).
type OIDCClientInfo struct {
	ID           string   `json:"id"`
	SignAlg      string   `json:"sign_alg"`
	Public       bool     `json:"public"`
	RedirectURIs []string `json:"redirect_uris,omitempty"`
	Note         string   `json:"note,omitempty"`
	CreatedBy    string   `json:"created_by"`
	CreatedAt    int64    `json:"created_at"`
}

// OIDCKeyListParams lists the signing keys, of one algorithm or ("") of all.
type OIDCKeyListParams struct {
	Alg string `json:"alg,omitempty"`
}

// OIDCKeyRotateParams names the algorithm whose current key is rotated.
type OIDCKeyRotateParams struct {
	Alg string `json:"alg"`
}

// OIDCKeyInfo is a signing key as listed (never its private half).
type OIDCKeyInfo struct {
	ID        string `json:"id"`
	Alg       string `json:"alg"`
	Current   bool   `json:"current"`
	CreatedAt int64  `json:"created_at"`
	RetireAt  int64  `json:"retire_at,omitempty"`
}

// OIDCDiscovery is the provider's discovery document.
type OIDCDiscovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserInfoEndpoint      string   `json:"userinfo_endpoint,omitempty"`
	JWKSURI               string   `json:"jwks_uri"`
	ResponseTypes         []string `json:"response_types_supported"`
	GrantTypes            []string `json:"grant_types_supported"`
	SubjectTypes          []string `json:"subject_types_supported"`
	SigningAlgs           []string `json:"id_token_signing_alg_values_supported"`
	TokenAuthMethods      []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
	Scopes                []string `json:"scopes_supported"`
}

// JWKSet is the provider's public key set.
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// JWK is one public key of the set.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}
