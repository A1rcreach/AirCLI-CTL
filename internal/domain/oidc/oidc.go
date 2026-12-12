// Package oidc is the pure part of the OpenID Connect provider: EdDSA
// (Ed25519, RFC 8037) signed JWTs, the JWK set, PKCE (S256 only, RFC
// 7636), redirect URI and client rules, and the discovery document. No
// I/O and no randomness: keys come from a seed the caller draws; time is
// passed in.
package oidc

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Lifetimes.
const (
	// AccessTTL is an access or ID token's lifetime.
	AccessTTL = 5 * time.Minute
	// CodeTTL is an authorization code's lifetime.
	CodeTTL = time.Minute
	// RetireAfter keeps a rotated-out key in the JWK set (verifying tokens
	// it signed) before it is deleted.
	RetireAfter = 2 * AccessTTL
	// Audience is the aud of an access token: airctl itself.
	Audience = "airctl"
	// Alg is the only signature algorithm.
	Alg = "EdDSA"
)

var b64 = base64.RawURLEncoding

// Key is a signing key: its id and the Ed25519 key derived from a seed.
type Key struct {
	ID      string
	Private ed25519.PrivateKey
}

// NewKey derives a key from a 32-byte seed.
func NewKey(id string, seed []byte) (Key, error) {
	if len(seed) != ed25519.SeedSize {
		return Key{}, errors.New("signing key seed must be 32 bytes")
	}
	return Key{ID: id, Private: ed25519.NewKeyFromSeed(seed)}, nil
}

// Public returns the public half.
func (k Key) Public() ed25519.PublicKey { return k.Private.Public().(ed25519.PublicKey) }

// JWKSet is the public key set (jwks_uri).
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// JWK is one public key of the set.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

// PublicJWK is the JWK of a public key.
func PublicJWK(kid string, pub ed25519.PublicKey) JWK {
	return JWK{Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(pub), Kid: kid, Alg: Alg, Use: "sig"}
}

// Claims are the claims airctl issues and checks.
type Claims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"` // account name
	Audience string `json:"aud"`
	Expiry   int64  `json:"exp"`
	IssuedAt int64  `json:"iat"`
	ClientID string `json:"client_id,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Nonce    string `json:"nonce,omitempty"`
	Role     string `json:"role,omitempty"`
}

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// Sign returns the compact JWS of claims.
func Sign(k Key, c Claims) string {
	h, _ := json.Marshal(header{Alg: Alg, Typ: "JWT", Kid: k.ID})
	p, _ := json.Marshal(c)
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	return in + "." + b64.EncodeToString(ed25519.Sign(k.Private, []byte(in)))
}

// IsJWT reports whether a bearer token has the compact JWS shape (a
// session token is plain hex).
func IsJWT(token string) bool { return strings.Count(token, ".") == 2 }

// ErrToken is any reason a token is refused (the reason is not told).
var ErrToken = errors.New("token not valid")

// Verify checks a token's signature against the key its kid names, its
// issuer, audience and expiry at now, and returns its claims.
func Verify(token string, keys map[string]ed25519.PublicKey, issuer, audience string, now time.Time) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, ErrToken
	}
	var h header
	var c Claims
	hb, err1 := b64.DecodeString(parts[0])
	pb, err2 := b64.DecodeString(parts[1])
	sig, err3 := b64.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || json.Unmarshal(hb, &h) != nil || json.Unmarshal(pb, &c) != nil {
		return Claims{}, ErrToken
	}
	pub, ok := keys[h.Kid]
	if !ok || h.Alg != Alg || !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return Claims{}, ErrToken
	}
	if c.Issuer != issuer || c.Audience != audience || c.Expiry <= now.Unix() || c.Subject == "" {
		return Claims{}, ErrToken
	}
	return c, nil
}

// VerifyPKCE checks a code verifier against an S256 challenge.
func VerifyPKCE(challenge, verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(b64.EncodeToString(sum[:])), []byte(challenge)) == 1
}

var clientIDRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,63}$`)

// ClientID validates a client id.
func ClientID(id string) error {
	if !clientIDRe.MatchString(id) {
		return errors.New("client id: lowercase letters, digits and '-', 2..64 characters, starting with a letter")
	}
	return nil
}

// RedirectURI validates a registered redirect URI: absolute https (or
// http on a loopback host for native tools), no fragment.
func RedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" || u.User != nil {
		return errors.New("redirect uri " + raw + ": absolute URL without fragment or user info required")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1" || u.Hostname() == "localhost"):
	default:
		return errors.New("redirect uri " + raw + ": https, or http on a loopback host")
	}
	return nil
}

// Discovery is the provider metadata (OpenID Connect Discovery 1.0).
type Discovery struct {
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

// Grant types.
const (
	GrantCode   = "authorization_code"
	GrantClient = "client_credentials"
)

// Endpoints are the provider's endpoint paths under the issuer.
type Endpoints struct{ Authorize, Token, JWKS string }

// Describe returns the discovery document of issuer.
func Describe(issuer string, e Endpoints) Discovery {
	return Discovery{Issuer: issuer, AuthorizationEndpoint: issuer + e.Authorize, TokenEndpoint: issuer + e.Token,
		JWKSURI: issuer + e.JWKS, ResponseTypes: []string{"code"}, GrantTypes: []string{GrantCode, GrantClient},
		SubjectTypes: []string{"public"}, SigningAlgs: []string{Alg},
		TokenAuthMethods:     []string{"client_secret_post", "client_secret_basic", "none"},
		CodeChallengeMethods: []string{"S256"}, Scopes: []string{"openid", "airctl"}}
}

// Issuer validates an issuer URL: https, no query or fragment, no
// trailing slash.
func Issuer(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(raw, "/") {
		return errors.New("issuer: https URL without query, fragment or trailing slash required")
	}
	return nil
}
