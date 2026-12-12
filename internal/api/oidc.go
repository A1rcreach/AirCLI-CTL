package api

// OIDC provider operations (identity module). The CTL service serves the
// HTTP endpoints at these paths under the issuer and turns each into one
// operation; the daemon keeps clients, codes and signing keys.
const (
	// OpIdentityOIDCDiscovery returns the provider metadata.
	OpIdentityOIDCDiscovery Op = "identity.oidc.discovery"
	// OpIdentityOIDCJWKS returns the public signing keys.
	OpIdentityOIDCJWKS Op = "identity.oidc.jwks"
	// OpIdentityOIDCAuthorize issues an authorization code to the calling
	// account for a registered client (the console's consent step).
	OpIdentityOIDCAuthorize Op = "identity.oidc.authorize"
	// OpIdentityOIDCToken exchanges a code (with its PKCE verifier) or
	// client credentials for tokens (CTL service connections only).
	OpIdentityOIDCToken Op = "identity.oidc.token"
	// Clients and signing keys (admin).
	OpIdentityOIDCClientList   Op = "identity.oidc.client.list"
	OpIdentityOIDCClientCreate Op = "identity.oidc.client.create"
	OpIdentityOIDCClientDelete Op = "identity.oidc.client.delete"
	OpIdentityOIDCKeyList      Op = "identity.oidc.key.list"
	// OpIdentityOIDCKeyRotate makes a new signing key current; the old one
	// keeps verifying until the tokens it signed have expired.
	OpIdentityOIDCKeyRotate Op = "identity.oidc.key.rotate"
)

// HTTP endpoint paths under the issuer (served by the CTL service).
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
// a bearer token to the CTL service and acts as its account.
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
type OIDCClientCreateParams struct {
	ID           string   `json:"id"`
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
	Public       bool     `json:"public"`
	RedirectURIs []string `json:"redirect_uris,omitempty"`
	Account      string   `json:"account,omitempty"`
	Note         string   `json:"note,omitempty"`
	CreatedBy    string   `json:"created_by"`
	CreatedAt    int64    `json:"created_at"`
}

// OIDCKeyInfo is a signing key as listed (never its private half).
type OIDCKeyInfo struct {
	ID        string `json:"id"`
	Current   bool   `json:"current"`
	CreatedAt int64  `json:"created_at"`
	RetireAt  int64  `json:"retire_at,omitempty"`
}
