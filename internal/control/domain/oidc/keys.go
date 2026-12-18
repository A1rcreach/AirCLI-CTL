package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// Alg is a JWS signature algorithm the provider signs with.
type Alg string

// The supported algorithms. EdDSA is the default of a client.
const (
	EdDSA Alg = "EdDSA"
	ES256 Alg = "ES256"
	RS256 Alg = "RS256"
)

// DefaultAlg signs the tokens of a client that names no algorithm.
const DefaultAlg = EdDSA

// RSA key sizes: new keys have RSABits, a key of fewer than MinRSABits is
// refused.
const (
	RSABits    = 3072
	MinRSABits = 2048
)

// Algs lists the supported algorithms in display order.
var Algs = []Alg{EdDSA, ES256, RS256}

// AlgNames is Algs as strings (the discovery document's list).
func AlgNames() []string {
	out := make([]string, len(Algs))
	for i, a := range Algs {
		out[i] = string(a)
	}
	return out
}

// ParseAlg validates an algorithm name.
func ParseAlg(s string) (Alg, error) {
	for _, a := range Algs {
		if string(a) == s {
			return a, nil
		}
	}
	return "", fmt.Errorf("signature algorithm %q: want one of %s", s, strings.Join(AlgNames(), ", "))
}

// Key is a signing key: its id, its algorithm and the private key.
type Key struct {
	ID     string
	Alg    Alg
	signer crypto.Signer
}

// checkType refuses a key that does not fit the algorithm (wrong type,
// curve other than P-256, RSA smaller than MinRSABits).
func checkType(alg Alg, pub crypto.PublicKey) error {
	switch p := pub.(type) {
	case ed25519.PublicKey:
		if alg == EdDSA {
			return nil
		}
	case *ecdsa.PublicKey:
		if alg == ES256 && p.Curve == elliptic.P256() {
			return nil
		}
	case *rsa.PublicKey:
		if alg == RS256 {
			if p.N.BitLen() < MinRSABits {
				return fmt.Errorf("RS256 key of %d bits: at least %d required", p.N.BitLen(), MinRSABits)
			}
			return nil
		}
	}
	return fmt.Errorf("a %T is not a %s key", pub, alg)
}

// NewKey wraps a private key for alg.
func NewKey(id string, alg Alg, s crypto.Signer) (Key, error) {
	if err := checkType(alg, s.Public()); err != nil {
		return Key{}, err
	}
	return Key{ID: id, Alg: alg, signer: s}, nil
}

// ParseKey reads a PKCS #8 private key (what Marshal returns).
func ParseKey(id string, alg Alg, pkcs8 []byte) (Key, error) {
	k, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return Key{}, errors.New("signing key: not a PKCS #8 private key")
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return Key{}, errors.New("signing key: not a signing key")
	}
	return NewKey(id, alg, s)
}

// Marshal is the private key as PKCS #8 (the plaintext that is sealed).
func (k Key) Marshal() ([]byte, error) { return x509.MarshalPKCS8PrivateKey(k.signer) }

// Public returns the verifying half.
func (k Key) Public() PublicKey { return PublicKey{Alg: k.Alg, Key: k.signer.Public()} }

// PublicKey is the verifying half of a Key.
type PublicKey struct {
	Alg Alg
	Key crypto.PublicKey
}

// Marshal is the key as PKIX (what is stored next to the sealed key).
func (p PublicKey) Marshal() ([]byte, error) { return x509.MarshalPKIXPublicKey(p.Key) }

// ParsePublic reads a PKIX public key for alg.
func ParsePublic(alg Alg, der []byte) (PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return PublicKey{}, errors.New("public key: not PKIX")
	}
	if err := checkType(alg, k); err != nil {
		return PublicKey{}, err
	}
	return PublicKey{Alg: alg, Key: k}, nil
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

// PublicJWK is the JWK of a public key: OKP/Ed25519 (RFC 8037), EC/P-256
// with 32-byte coordinates (RFC 7518 §6.2) or RSA with the minimal
// big-endian modulus and exponent (RFC 7518 §6.3).
func PublicJWK(kid string, p PublicKey) JWK {
	j := JWK{Kid: kid, Alg: string(p.Alg), Use: "sig"}
	switch k := p.Key.(type) {
	case ed25519.PublicKey:
		j.Kty, j.Crv, j.X = "OKP", "Ed25519", b64.EncodeToString(k)
	case *ecdsa.PublicKey:
		j.Kty, j.Crv = "EC", "P-256"
		// the uncompressed point is 0x04 || X || Y, each coordinate 32 bytes
		pt, _ := k.Bytes()
		j.X, j.Y = b64.EncodeToString(pt[1:33]), b64.EncodeToString(pt[33:])
	case *rsa.PublicKey:
		j.Kty, j.N, j.E = "RSA", b64.EncodeToString(k.N.Bytes()), b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())
	}
	return j
}

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type ecSig struct{ R, S *big.Int }

// Sign returns the compact JWS of claims signed by k.
func Sign(k Key, c Claims) (string, error) {
	return SignClaims(k, c)
}

// SignClaims returns the compact JWS of arbitrary JSON-serializable claims signed by k.
func SignClaims(k Key, claims any) (string, error) {
	h, _ := json.Marshal(header{Alg: string(k.Alg), Typ: "JWT", Kid: k.ID})
	p, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	var sig []byte
	switch k.Alg {
	case EdDSA:
		sig, err = k.signer.Sign(nil, []byte(in), crypto.Hash(0))
	case ES256:
		sum := sha256.Sum256([]byte(in))
		var der []byte
		if der, err = k.signer.Sign(nil, sum[:], crypto.SHA256); err == nil {
			var rs ecSig
			if _, err = asn1.Unmarshal(der, &rs); err == nil {
				sig = append(rs.R.FillBytes(make([]byte, 32)), rs.S.FillBytes(make([]byte, 32))...) // JWS: R || S
			}
		}
	case RS256:
		sum := sha256.Sum256([]byte(in))
		sig, err = k.signer.Sign(nil, sum[:], crypto.SHA256)
	default:
		err = fmt.Errorf("unsupported algorithm %q", k.Alg)
	}
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	return in + "." + b64.EncodeToString(sig), nil
}

// VerifySig checks the JWS signature over the signing input with the algorithm the key is for.
func VerifySig(p PublicKey, in string, sig []byte) bool {
	return verifySig(p, in, sig)
}

// verifySig checks the signature over the signing input with the
// algorithm the key is for.
func verifySig(p PublicKey, in string, sig []byte) bool {
	switch k := p.Key.(type) {
	case ed25519.PublicKey:
		return p.Alg == EdDSA && ed25519.Verify(k, []byte(in), sig)
	case *ecdsa.PublicKey:
		if p.Alg != ES256 || len(sig) != 64 {
			return false
		}
		der, err := asn1.Marshal(ecSig{new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])})
		sum := sha256.Sum256([]byte(in))
		return err == nil && ecdsa.VerifyASN1(k, sum[:], der)
	case *rsa.PublicKey:
		sum := sha256.Sum256([]byte(in))
		return p.Alg == RS256 && rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig) == nil
	}
	return false
}

// Verify checks a token's signature against the key its kid names (the
// header's alg must be that key's algorithm: a token never picks the
// algorithm), its issuer, audience and expiry at now, and returns its
// claims.
func Verify(token string, keys map[string]PublicKey, issuer, audience string, now time.Time) (Claims, error) {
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
	if !ok || h.Alg != string(pub.Alg) || !verifySig(pub, parts[0]+"."+parts[1], sig) {
		return Claims{}, ErrToken
	}
	if c.Issuer != issuer || c.Audience != audience || c.Expiry <= now.Unix() || c.Subject == "" {
		return Claims{}, ErrToken
	}
	return c, nil
}
