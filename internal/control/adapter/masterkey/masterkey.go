// Package masterkey is the CTL service's master key: a 32-byte key
// systemd decrypts from a systemd-creds credential at start
// (LoadCredentialEncrypted=ctl-master:<sealed file> in the unit) into
// $CREDENTIALS_DIRECTORY, a memory file system only the service reads.
// The service needs no root for it and never sees the sealed file. Each
// record is sealed with AES-256-GCM under the key, bound to where it is
// stored (port.Binding as additional data); a missing or malformed key
// refuses the start (fail-closed).
package masterkey

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
)

// Credential is the credential name of the master key in the unit.
const Credential = "ctl-master"

// Size is the key length (AES-256).
const Size = 32

// Key seals and opens records under the master key.
type Key struct {
	aead cipher.AEAD
	ids  port.IDs
}

var _ port.Sealer = (*Key)(nil)

// Load reads the master key from dir (the unit's $CREDENTIALS_DIRECTORY);
// nonces come from ids (the one source of randomness).
func Load(dir string, ids port.IDs) (*Key, error) {
	if dir == "" {
		return nil, errors.New("master key: CREDENTIALS_DIRECTORY is not set (the unit needs LoadCredentialEncrypted=" + Credential + ":...)")
	}
	raw, err := fsx.ReadCredential(dir, Credential, Size)
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	defer clear(raw)
	return New(raw, ids)
}

// New builds a key from its raw bytes (the caller clears them).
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

// Seal encrypts plaintext bound to b: a random nonce, then the
// ciphertext.
func (k *Key) Seal(b port.Binding, plaintext []byte) ([]byte, error) {
	// a fresh random token (hex) gives the nonce
	tok, err := hex.DecodeString(k.ids.Token())
	if err != nil || len(tok) < k.aead.NonceSize() {
		return nil, errors.New("master key: no random nonce")
	}
	nonce := tok[:k.aead.NonceSize()]
	return k.aead.Seal(nonce, nonce, plaintext, b.AdditionalData()), nil
}

// Open decrypts a record sealed by Seal under the same binding.
func (k *Key) Open(b port.Binding, sealed []byte) ([]byte, error) {
	n := k.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("master key: sealed record too short")
	}
	out, err := k.aead.Open(nil, sealed[:n], sealed[n:], b.AdditionalData())
	if err != nil {
		return nil, fmt.Errorf("master key: the record does not open under this key at %s/%s (%s)", b.Table, b.Row, b.Purpose)
	}
	return out, nil
}
