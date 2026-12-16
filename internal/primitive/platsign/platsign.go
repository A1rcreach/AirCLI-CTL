// Package platsign signs and verifies hub desired-state envelopes with
// Ed25519. Keys are supplied by the caller; this package never reads the
// filesystem (archtest: primitives stay free of host I/O).
package platsign

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// Generate returns a new Ed25519 key pair (seed-derived public/private).
func Generate(rand ioReader) (pub, priv []byte, err error) {
	if rand == nil {
		return nil, nil, errors.New("nil rand")
	}
	return ed25519.GenerateKey(rand)
}

// ioReader is the subset of io.Reader Generate needs (avoids importing io
// solely for the name in the signature surface of tests that pass keys).
type ioReader interface {
	Read([]byte) (int, error)
}

// Sign returns hex(ed25519.Sign(priv, sha256(message))).
func Sign(priv ed25519.PrivateKey, message []byte) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("bad private key size")
	}
	sum := sha256.Sum256(message)
	return hex.EncodeToString(ed25519.Sign(priv, sum[:])), nil
}

// Verify checks a hex signature from Sign.
func Verify(pub ed25519.PublicKey, message []byte, sigHex string) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("bad public key size")
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return fmt.Errorf("signature hex: %w", err)
	}
	sum := sha256.Sum256(message)
	if !ed25519.Verify(pub, sum[:], sig) {
		return errors.New("bad signature")
	}
	return nil
}

// PublicFromPrivate returns the public half of an Ed25519 private key.
func PublicFromPrivate(priv ed25519.PrivateKey) (ed25519.PublicKey, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("bad private key size")
	}
	return priv.Public().(ed25519.PublicKey), nil
}
