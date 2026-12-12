// Package masterkey is the CTL service's master key: a 32-byte key
// systemd decrypts from a systemd-creds credential at start
// (LoadCredentialEncrypted= in the unit) into $CREDENTIALS_DIRECTORY.
// The service needs no root for it. Each record is sealed with
// AES-256-GCM under the key; a missing or malformed key refuses the
// start (fail-closed).
package masterkey

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Credential is the credential name of the master key in the unit
// (LoadCredentialEncrypted=Credential:<sealed file>).
const Credential = "ctl-master-key"

// Size is the key length (AES-256).
const Size = 32

// Key seals and unseals records under the master key.
type Key struct {
	aead cipher.AEAD
	ids  port.IDs
}

// Load reads the master key from dir (the unit's $CREDENTIALS_DIRECTORY);
// nonces come from ids (the one source of randomness).
func Load(dir string, ids port.IDs) (*Key, error) {
	if dir == "" {
		return nil, errors.New("master key: CREDENTIALS_DIRECTORY is not set (the unit needs LoadCredentialEncrypted=" + Credential + ":...)")
	}
	b, err := os.ReadFile(filepath.Join(dir, Credential))
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	return New(b, ids)
}

// New builds a key from its raw bytes.
func New(raw []byte, ids port.IDs) (*Key, error) {
	if len(raw) != Size {
		return nil, fmt.Errorf("master key: %d bytes, want %d", len(raw), Size)
	}
	blk, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return &Key{aead: aead, ids: ids}, nil
}

// Encrypt seals plaintext: a random nonce followed by the ciphertext.
func (k *Key) Encrypt(_ context.Context, plaintext []byte) ([]byte, error) {
	// a fresh random token (hex) gives the nonce
	tok, err := hex.DecodeString(k.ids.Token())
	if err != nil || len(tok) < k.aead.NonceSize() {
		return nil, errors.New("master key: no random nonce")
	}
	nonce := tok[:k.aead.NonceSize()]
	return k.aead.Seal(nonce, nonce, plaintext, nil), nil
}

// Unseal opens a record sealed by Encrypt.
func (k *Key) Unseal(_ context.Context, sealed []byte) ([]byte, error) {
	n := k.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("master key: sealed record too short")
	}
	out, err := k.aead.Open(nil, sealed[:n], sealed[n:], nil)
	if err != nil {
		return nil, errors.New("master key: sealed record does not open under this key")
	}
	return out, nil
}
