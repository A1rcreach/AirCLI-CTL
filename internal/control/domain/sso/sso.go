// Package sso is the business-plane Single Sign-On domain for hosted
// services and gateway forward-auth. It is strictly isolated from the
// control-plane identity domain: SSO accounts and tickets never grant
// control-plane access.
package sso

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// TicketAudience is the fixed audience of gateway forward-auth tickets.
const TicketAudience = "gateway-app"

// Account is one business SSO user managed by control-plane admins.
type Account struct {
	Username     string   `json:"username"`
	DisplayName  string   `json:"display_name,omitempty"`
	Email        string   `json:"email,omitempty"`
	Groups       []string `json:"groups"`
	PasswordHash string   `json:"-"`
	Disabled     bool     `json:"disabled"`
	Failures     int      `json:"-"`
	LockedUntil  int64    `json:"-"`
	CreatedAt    int64    `json:"created_at"`
	UpdatedAt    int64    `json:"updated_at"`
}

// Session is an active browser session in the business SSO domain.
type Session struct {
	IDHash    string   `json:"-"`
	Username  string   `json:"username"`
	Groups    []string `json:"groups"`
	ExpiresAt int64    `json:"expires_at"`
	CreatedAt int64    `json:"created_at"`
}

// Ticket is a short-lived Ed25519-signed forward-auth assertion that any
// Hub or Spoke gateway endpoint can verify offline.
type Ticket struct {
	KeyID   string   `json:"kid,omitempty"`
	Sub     string   `json:"sub"`
	Email   string   `json:"email,omitempty"`
	Groups  []string `json:"groups,omitempty"`
	Aud     string   `json:"aud"`
	ExpUnix int64    `json:"exp"`
}

// SignTicket signs a forward-auth Ticket with priv using compact base64url(payload).base64url(sig).
func SignTicket(priv ed25519.PrivateKey, sub string, groups []string, ttl time.Duration, now int64) (string, error) {
	return SignTicketWithKey(priv, "", sub, "", groups, ttl, now)
}

// SignTicketWithKey signs a forward-auth Ticket including optional kid and email.
func SignTicketWithKey(priv ed25519.PrivateKey, keyID, sub, email string, groups []string, ttl time.Duration, now int64) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("sso: invalid ed25519 private key")
	}
	if sub == "" {
		return "", errors.New("sso: empty subject")
	}
	t := Ticket{
		KeyID:   keyID,
		Sub:     sub,
		Email:   email,
		Groups:  append([]string(nil), groups...),
		Aud:     TicketAudience,
		ExpUnix: now + int64(ttl.Seconds()),
	}
	payload, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	encPayload := base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(priv, []byte(encPayload))
	return encPayload + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyTicket verifies a compact Ed25519 forward-auth ticket offline.
func VerifyTicket(pub ed25519.PublicKey, token string, now int64) (Ticket, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Ticket{}, errors.New("sso: invalid ed25519 public key")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Ticket{}, errors.New("sso: malformed ticket")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !ed25519.Verify(pub, []byte(parts[0]), sig) {
		return Ticket{}, errors.New("sso: invalid ticket signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Ticket{}, errors.New("sso: malformed ticket payload")
	}
	var t Ticket
	if err := json.Unmarshal(raw, &t); err != nil {
		return Ticket{}, errors.New("sso: bad ticket json")
	}
	if t.Aud != TicketAudience {
		return Ticket{}, errors.New("sso: wrong ticket audience")
	}
	if t.Sub == "" || t.ExpUnix <= now {
		return Ticket{}, errors.New("sso: ticket expired")
	}
	return t, nil
}
