package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

func genKey(t *testing.T, alg Alg, id string) Key {
	t.Helper()
	var s crypto.Signer
	var err error
	switch alg {
	case EdDSA:
		_, s, err = ed25519.GenerateKey(nil)
	case ES256:
		s, err = ecdsa.GenerateKey(elliptic.P256(), nil)
	case RS256:
		s, err = rsa.GenerateKey(nil, RSABits)
	}
	if err != nil {
		t.Fatal(err)
	}
	k, err := NewKey(id, alg, s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var (
	now    = time.Unix(1_700_000_000, 0)
	claims = Claims{Issuer: "https://ctl.example", Subject: "alice", Audience: Audience, Expiry: now.Add(AccessTTL).Unix(), IssuedAt: now.Unix()}
)

// Every algorithm signs, and the token verifies with the public key
// read back from the JWK the provider publishes (rebuilt here from the
// JSON, as a relying party would).
func TestSignVerifyThroughJWKS(t *testing.T) {
	for _, alg := range Algs {
		t.Run(string(alg), func(t *testing.T) {
			k := genKey(t, alg, "kid-"+string(alg))
			tok, err := Sign(k, claims)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(JWKSet{Keys: []JWK{PublicJWK(k.ID, k.Public())}})
			var set JWKSet
			if err := json.Unmarshal(raw, &set); err != nil {
				t.Fatal(err)
			}
			pub := publicFromJWK(t, set.Keys[0])
			keys := map[string]PublicKey{k.ID: pub}
			if got, err := Verify(tok, keys, claims.Issuer, Audience, now); err != nil || got.Subject != "alice" {
				t.Fatalf("verify: %+v %v", got, err)
			}
			parts := strings.Split(tok, ".")
			header := string(must64(t, parts[0]))
			if !strings.Contains(header, `"alg":"`+string(alg)+`"`) || !strings.Contains(header, `"kid":"`+k.ID+`"`) {
				t.Errorf("header %s", header)
			}
			// refusals
			if _, err := Verify(tok, keys, claims.Issuer, Audience, now.Add(AccessTTL)); err == nil {
				t.Error("expired accepted")
			}
			if _, err := Verify(tok, keys, "https://evil", Audience, now); err == nil {
				t.Error("wrong issuer accepted")
			}
			if _, err := Verify(tok, nil, claims.Issuer, Audience, now); err == nil {
				t.Error("unknown kid accepted")
			}
			if _, err := Verify(parts[0]+"."+parts[1]+"x."+parts[2], keys, claims.Issuer, Audience, now); err == nil {
				t.Error("tampered payload accepted")
			}
			bad := []byte(parts[2])
			bad[3] ^= 1
			if _, err := Verify(parts[0]+"."+parts[1]+"."+string(bad), keys, claims.Issuer, Audience, now); err == nil {
				t.Error("tampered signature accepted")
			}
			// a key never verifies a token of another algorithm's header
			for _, other := range Algs {
				if other == alg {
					continue
				}
				h := strings.Replace(header, string(alg), string(other), 1)
				forged := b64.EncodeToString([]byte(h)) + "." + parts[1] + "." + parts[2]
				if _, err := Verify(forged, keys, claims.Issuer, Audience, now); err == nil {
					t.Errorf("header alg %s accepted by a %s key", other, alg)
				}
			}
		})
	}
	if !IsJWT("a.b.c") || IsJWT("abcdef") {
		t.Error("IsJWT")
	}
}

func must64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// publicFromJWK rebuilds a public key from a JWK using only the
// standard library (not this package's reader), checking the encoding.
func publicFromJWK(t *testing.T, j JWK) PublicKey {
	t.Helper()
	if j.Use != "sig" || j.Kid == "" {
		t.Fatalf("jwk %+v", j)
	}
	switch j.Alg {
	case "EdDSA":
		if j.Kty != "OKP" || j.Crv != "Ed25519" || j.Y != "" || j.N != "" || len(must64(t, j.X)) != ed25519.PublicKeySize {
			t.Fatalf("EdDSA jwk %+v", j)
		}
		return PublicKey{Alg: EdDSA, Key: ed25519.PublicKey(must64(t, j.X))}
	case "ES256":
		if j.Kty != "EC" || j.Crv != "P-256" || len(must64(t, j.X)) != 32 || len(must64(t, j.Y)) != 32 || j.N != "" {
			t.Fatalf("ES256 jwk %+v", j)
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, append(must64(t, j.X), must64(t, j.Y)...)...))
		if err != nil {
			t.Fatalf("ES256 point not on the curve: %v", err)
		}
		return PublicKey{Alg: ES256, Key: pub}
	case "RS256":
		n := new(big.Int).SetBytes(must64(t, j.N))
		if j.Kty != "RSA" || j.X != "" || j.Crv != "" || n.BitLen() < MinRSABits || must64(t, j.N)[0] == 0 {
			t.Fatalf("RS256 jwk kty=%s bits=%d", j.Kty, n.BitLen())
		}
		return PublicKey{Alg: RS256, Key: &rsa.PublicKey{N: n, E: int(new(big.Int).SetBytes(must64(t, j.E)).Int64())}}
	}
	t.Fatalf("jwk alg %q", j.Alg)
	return PublicKey{}
}

// A key survives the round trip through its stored forms (PKCS #8 sealed,
// PKIX public), and a key of the wrong kind or size is refused.
func TestKeyForms(t *testing.T) {
	for _, alg := range Algs {
		k := genKey(t, alg, "k")
		der, err := k.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseKey("k", alg, der)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		tok, _ := Sign(back, claims)
		pubDER, _ := k.Public().Marshal()
		pub, err := ParsePublic(alg, pubDER)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(tok, map[string]PublicKey{"k": pub}, claims.Issuer, Audience, now); err != nil {
			t.Errorf("%s: restored key's token: %v", alg, err)
		}
		for _, other := range Algs {
			if other != alg {
				if _, err := ParseKey("k", other, der); err == nil {
					t.Errorf("%s key accepted as %s", alg, other)
				}
				if _, err := ParsePublic(other, pubDER); err == nil {
					t.Errorf("%s public key accepted as %s", alg, other)
				}
			}
		}
	}
	small, err := rsa.GenerateKey(nil, 1024)
	if err == nil {
		if _, err := NewKey("k", RS256, small); err == nil {
			t.Error("1024-bit RSA accepted")
		}
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), nil)
	if _, err := NewKey("k", ES256, p384); err == nil {
		t.Error("P-384 accepted as ES256")
	}
	if _, err := ParseKey("k", EdDSA, []byte("junk")); err == nil {
		t.Error("junk accepted")
	}
	if _, err := ParseAlg("HS256"); err == nil {
		t.Error("HS256 accepted")
	}
	if got := Describe("https://ctl.example", Endpoints{}).SigningAlgs; strings.Join(got, ",") != "EdDSA,ES256,RS256" {
		t.Errorf("discovery algs %v", got)
	}
}
