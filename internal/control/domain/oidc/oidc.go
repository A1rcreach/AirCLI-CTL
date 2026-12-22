// Package oidc is the pure part of the OpenID Connect provider: JWTs
// signed with EdDSA (Ed25519, RFC 8037), ES256 (ECDSA P-256) or RS256
// (RSA PKCS #1 signatures with SHA-256), the JWK set, PKCE (S256 only, RFC 7636),
// redirect URI and client rules, and the discovery document. No I/O and
// no randomness: key pairs come from the caller (port.SigningKeys), time
// is passed in.
package oidc

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Lifetimes.
const (
	// AccessTTL is an access or ID token's lifetime.
	AccessTTL = 5 * time.Minute
	// CodeTTL is an authorization code's lifetime.
	CodeTTL = time.Minute
	// Audience is the aud of an access token: airctl itself.
	Audience = "airctl"
)

var b64 = base64.RawURLEncoding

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
}

// IsJWT reports whether a bearer token has the compact JWS shape (a
// session token is plain hex).
func IsJWT(token string) bool { return strings.Count(token, ".") == 2 }

// ErrToken is any reason a token is refused (the reason is not told).
var ErrToken = errors.New("token not valid")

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
		return fault.User(fault.Invalid, "err.detail.sso.redirect_uri_absolute", map[string]string{"uri": raw}, "redirect uri %s: absolute URL without fragment or user info required", raw)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1" || u.Hostname() == "localhost"):
	default:
		return fault.User(fault.Invalid, "err.detail.sso.redirect_uri_https", map[string]string{"uri": raw}, "redirect uri %s: https, or http on a loopback host", raw)
	}
	return nil
}

// Discovery is the provider metadata (OpenID Connect Discovery 1.0).
type Discovery struct {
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

// Grant types (Authorization Code + PKCE S256 only).
const (
	GrantCode = "authorization_code"
)

// Endpoints are the provider's endpoint paths under the issuer.
type Endpoints struct{ Authorize, Token, UserInfo, JWKS string }

// Describe returns the discovery document of issuer.
func Describe(issuer string, e Endpoints) Discovery {
	return Discovery{
		Issuer:                issuer,
		AuthorizationEndpoint: issuer + e.Authorize,
		TokenEndpoint:         issuer + e.Token,
		UserInfoEndpoint:      issuer + e.UserInfo,
		JWKSURI:               issuer + e.JWKS,
		ResponseTypes:         []string{"code"},
		GrantTypes:            []string{GrantCode},
		SubjectTypes:          []string{"public"},
		SigningAlgs:           AlgNames(),
		TokenAuthMethods:      []string{"client_secret_post", "client_secret_basic", "none"},
		CodeChallengeMethods:  []string{"S256"},
		Scopes:                []string{"openid", "profile", "email", "groups"},
	}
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
