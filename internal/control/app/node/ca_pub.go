package node

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// HubSigningPublicFromCA returns the CA certificate's ed25519 public key
// (same key signs desired envelopes).
func HubSigningPublicFromCA(caPEM string) (ed25519.PublicKey, error) {
	block, _ := pem.Decode([]byte(caPEM))
	if block == nil {
		return nil, fault.User(fault.Invalid, "err.detail.node.bad_ca_pem", nil, "bad ca pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, fault.User(fault.Invalid, "err.detail.node.ca_not_ed25519", nil, "ca not ed25519")
	}
	return pub, nil
}
