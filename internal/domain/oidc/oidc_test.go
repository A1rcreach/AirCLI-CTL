package oidc

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestSignVerify(t *testing.T) {
	k, err := NewKey("k1", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	c := Claims{Issuer: "https://ctl.example", Subject: "alice", Audience: Audience, Expiry: now.Add(AccessTTL).Unix(), IssuedAt: now.Unix()}
	tok := Sign(k, c)
	keys := map[string]ed25519.PublicKey{"k1": k.Public()}
	if got, err := Verify(tok, keys, c.Issuer, Audience, now); err != nil || got.Subject != "alice" {
		t.Fatalf("verify: %+v %v", got, err)
	}
	for name, bad := range map[string]func() (string, map[string]ed25519.PublicKey, string, time.Time){
		"expired": func() (string, map[string]ed25519.PublicKey, string, time.Time) {
			return tok, keys, c.Issuer, now.Add(AccessTTL)
		},
		"issuer": func() (string, map[string]ed25519.PublicKey, string, time.Time) {
			return tok, keys, "https://evil", now
		},
		"no key": func() (string, map[string]ed25519.PublicKey, string, time.Time) { return tok, nil, c.Issuer, now },
		"tampered": func() (string, map[string]ed25519.PublicKey, string, time.Time) {
			return strings.Replace(tok, ".", ".x", 1), keys, c.Issuer, now
		},
	} {
		tk, ks, iss, at := bad()
		if _, err := Verify(tk, ks, iss, Audience, at); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if !IsJWT(tok) || IsJWT("abcdef") {
		t.Error("IsJWT")
	}
}

func TestPKCEAndRules(t *testing.T) {
	v := strings.Repeat("a", 43)
	sum := sha256.Sum256([]byte(v))
	ch := base64.RawURLEncoding.EncodeToString(sum[:])
	if !VerifyPKCE(ch, v) || VerifyPKCE(ch, v+"b") || VerifyPKCE(ch, "short") {
		t.Error("pkce")
	}
	for uri, ok := range map[string]bool{"https://a.example/cb": true, "http://127.0.0.1:8080/cb": true, "http://a.example/cb": false, "https://a.example/cb#x": false, "/cb": false} {
		if (RedirectURI(uri) == nil) != ok {
			t.Errorf("redirect %s", uri)
		}
	}
	if Issuer("https://ctl.example") != nil || Issuer("https://ctl.example/") == nil || Issuer("http://ctl.example") == nil {
		t.Error("issuer")
	}
	if ClientID("komari-probe") != nil || ClientID("Bad") == nil {
		t.Error("client id")
	}
}
