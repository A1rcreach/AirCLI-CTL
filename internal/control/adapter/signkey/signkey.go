// Package signkey implements port.SigningKeys with the standard
// library's key generators. They draw from the runtime's secure random
// source themselves (the reader parameter is legacy and ignored since Go
// 1.26), so this package needs no random source of its own.
package signkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Generator implements port.SigningKeys.
type Generator struct{}

var _ port.SigningKeys = Generator{}

// Generate returns a new key pair for alg: Ed25519, ECDSA P-256, or RSA
// with oidc.RSABits.
func (Generator) Generate(alg oidc.Alg) (crypto.Signer, error) {
	switch alg {
	case oidc.EdDSA:
		_, k, err := ed25519.GenerateKey(nil)
		return k, err
	case oidc.ES256:
		return ecdsa.GenerateKey(elliptic.P256(), nil)
	case oidc.RS256:
		return rsa.GenerateKey(nil, oidc.RSABits)
	}
	return nil, fmt.Errorf("unsupported signature algorithm %q", alg)
}
