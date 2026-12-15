package api

// OIDC provider operations (identity module). The control service serves the
// HTTP endpoints at these paths under the issuer and turns each into one
// operation; the host agent keeps clients, codes and signing keys.
const (
	// OpIdentityOIDCDiscovery returns the provider metadata.
	OpIdentityOIDCDiscovery Op = "identity.oidc.discovery"
	// OpIdentityOIDCJWKS returns the public signing keys.
	OpIdentityOIDCJWKS Op = "identity.oidc.jwks"
	// OpIdentityOIDCAuthorize issues an authorization code to the calling
	// account for a registered client (the console's consent step).
	OpIdentityOIDCAuthorize Op = "identity.oidc.authorize"
	// OpIdentityOIDCToken exchanges a code (with its PKCE verifier) or
	// client credentials for tokens (control service connections only).
	OpIdentityOIDCToken Op = "identity.oidc.token"
	// Clients and signing keys (admin).
	OpIdentityOIDCClientList   Op = "identity.oidc.client.list"
	OpIdentityOIDCClientCreate Op = "identity.oidc.client.create"
	OpIdentityOIDCClientDelete Op = "identity.oidc.client.delete"
	OpIdentityOIDCKeyList      Op = "identity.oidc.key.list"
	// OpIdentityOIDCKeyRotate makes a new signing key of one algorithm
	// current; the old one keeps verifying for the grace period
	// (identity.oidc.rotation_grace_seconds).
	OpIdentityOIDCKeyRotate Op = "identity.oidc.key.rotate"
)

// HTTP endpoint paths under the issuer (served by the control service).
const (
	OIDCPathDiscovery = "/.well-known/openid-configuration"
	OIDCPathAuthorize = "/oidc/authorize"
	OIDCPathToken     = "/oidc/token"
	OIDCPathJWKS      = "/oidc/jwks"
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

// OIDCTokenParams is a token request (RFC 6749 §4.1.3 and §4.4).
type OIDCTokenParams struct {
	GrantType    string `json:"grant_type"`
	Code         string `json:"code,omitempty"`
	RedirectURI  string `json:"redirect_uri,omitempty"`
	CodeVerifier string `json:"code_verifier,omitempty"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// Redacted drops the code, the verifier and the client secret.
func (p *OIDCTokenParams) Redacted() any {
	return OIDCTokenParams{GrantType: p.GrantType, RedirectURI: p.RedirectURI, ClientID: p.ClientID, Scope: p.Scope}
}

// OIDCTokenResult is a token response. The access token is presented as
// a bearer token to the control service and acts as its account.
type OIDCTokenResult struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	IDToken     string `json:"id_token,omitempty"`
	Scope       string `json:"scope,omitempty"`
}

// OIDCClientCreateParams registers a client. A public client has no
// secret and may only use the authorization code flow; a confidential
// client gets a secret (shown once). Account is the account a
// client_credentials token acts as ("" = that grant is refused).
// SignAlg is the algorithm the client's tokens are signed with (EdDSA,
// ES256 or RS256; "" = EdDSA).
type OIDCClientCreateParams struct {
	ID           string   `json:"id"`
	SignAlg      string   `json:"sign_alg,omitempty"`
	RedirectURIs []string `json:"redirect_uris,omitempty"`
	Account      string   `json:"account,omitempty"`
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
	Account      string   `json:"account,omitempty"`
	Note         string   `json:"note,omitempty"`
	CreatedBy    string   `json:"created_by"`
	CreatedAt    int64    `json:"created_at"`
}

// OIDCKeyListParams lists the signing keys, of one algorithm or ("" ) of
// all.
type OIDCKeyListParams struct {
	Alg string `json:"alg,omitempty"`
}

// OIDCKeyRotateParams names the algorithm whose current key is rotated;
// the other algorithms' keys are not touched.
type OIDCKeyRotateParams struct {
	Alg string `json:"alg"`
}

// OIDCKeyInfo is a signing key as listed (never its private half).
// RetireAt is when a rotated-out key stops verifying: the time it was
// rotated out plus the current identity.oidc.rotation_grace_seconds.
type OIDCKeyInfo struct {
	ID        string `json:"id"`
	Alg       string `json:"alg"`
	Current   bool   `json:"current"`
	CreatedAt int64  `json:"created_at"`
	RetireAt  int64  `json:"retire_at,omitempty"`
}

// OIDCDiscovery is the provider's discovery document
// (identity.oidc.discovery, /.well-known/openid-configuration).
type OIDCDiscovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	ResponseTypes         []string `json:"response_types_supported"`
	GrantTypes            []string `json:"grant_types_supported"`
	SubjectTypes          []string `json:"subject_types_supported"`
	SigningAlgs           []string `json:"id_token_signing_alg_values_supported"`
	TokenAuthMethods      []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
	Scopes                []string `json:"scopes_supported"`
}

// JWKSet is the provider's public key set (identity.oidc.jwks, jwks_uri).
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// JWK is one public key of the set (RFC 7517; the key type decides which
// of crv, x, y, n and e are present).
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
