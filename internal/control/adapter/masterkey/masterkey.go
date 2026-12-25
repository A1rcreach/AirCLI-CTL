// Package masterkey is the control service's master key: a 32-byte key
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
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// Size is the key length (AES-256).
const Size = 32

// Key seals and opens records under the master key.
type Key struct {
	aead cipher.AEAD
	ids  ids.IDs
	id   string
}

// idLabel is the HKDF label of a key's identifier.
const idLabel = "airctl ctl master key id"

var _ port.Sealer = (*Key)(nil)

// Load reads the master key, the credential name, from dir (the unit's
// $CREDENTIALS_DIRECTORY); nonces come from ids (the one source of
// randomness).
func Load(dir, name string, ids ids.IDs) (*Key, error) {
	if dir == "" {
		return nil, errors.New("master key: CREDENTIALS_DIRECTORY is not set (the unit needs LoadCredentialEncrypted=" + name + ":...)")
	}
	raw, err := fsx.ReadCredential(dir, name, Size)
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	defer clear(raw)
	return New(raw, ids)
}

// New builds a key from its raw bytes (the caller clears them).
func New(raw []byte, ids ids.IDs) (*Key, error) {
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
	// the identifier is derived (HKDF-SHA256 with a fixed label), so it
	// reveals nothing of the key: not a hash prefix, not the key
	id, err := hkdf.Key(sha256.New, raw, nil, idLabel, 16)
	if err != nil {
		return nil, err
	}
	return &Key{aead: aead, ids: ids, id: hex.EncodeToString(id)}, nil
}

// ID identifies the key (ctl.db meta master_key_id records which key the
// sealed rows are under).
func (k *Key) ID() string { return k.id }

// LoadNext reads the next key of a rotation, name, from dir: nil when
// the unit does not load one.
func LoadNext(dir, name string, ids ids.IDs) (*Key, error) {
	if dir == "" {
		return nil, nil
	}
	if ok, err := fsx.CredentialExists(dir, name); err != nil || !ok {
		return nil, err
	}
	return Load(dir, name, ids)
}

// Seal encrypts plaintext bound to b: a random nonce, then the
// ciphertext.
func (k *Key) Seal(b port.Binding, plaintext []byte) ([]byte, error) {
	if b.Table == "" || b.Purpose == "" {
		return nil, errors.New("master key: binding requires non-empty table and purpose")
	}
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
	if b.Table == "" || b.Purpose == "" {
		return nil, errors.New("master key: binding requires non-empty table and purpose")
	}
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
