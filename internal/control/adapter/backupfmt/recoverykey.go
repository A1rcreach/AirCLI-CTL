package backupfmt

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	recoverySeedSize    = 32
	recoveryHRP         = "airk"
	recoveryCarrierVer  = 0x01
	protectedPrefix     = "airkp1:"
	protectedSaltSize   = 16
	protectedNonceSize  = chacha20poly1305.NonceSizeX
	protectedHeaderSize = 1 + 4 + 4 + 1
	protectedSealedSize = recoverySeedSize + chacha20poly1305.Overhead
	protectedTotalSize  = protectedHeaderSize + protectedSaltSize + protectedNonceSize + protectedSealedSize

	// RFC 9106 second recommended parameters (aligned with adapter/argon2id).
	argonMemoryKiB uint32 = 64 * 1024
	argonTime      uint32 = 3
	argonThreads   uint8  = 2

	// Upper bounds enforced when unwrapping untrusted protected carriers.
	argonMaxMemoryKiB uint32 = 1024 * 1024 // 1 GiB
	argonMinMemoryKiB uint32 = 1024        // 1 MiB
	argonMaxTime      uint32 = 16
	argonMaxThreads   uint8  = 8
)

// RecoveryCodec implements port.RecoveryKeyCodec using ids.IDs for all randomness.
type RecoveryCodec struct {
	IDs ids.IDs
}

var _ port.RecoveryKeyCodec = (*RecoveryCodec)(nil)

// Generate creates a fresh 256-bit X25519 recovery seed, its public key, and its 16-hex fingerprint.
func (c *RecoveryCodec) Generate() (seed, pub []byte, fp string, err error) {
	seed = c.IDs.Secret(recoverySeedSize)
	pub, fp, err = PublicFromSeed(seed)
	if err != nil {
		clear(seed)
		return nil, nil, "", err
	}
	return seed, pub, fp, nil
}

// PublicFromSeed derives the X25519 public key and 16-hex fingerprint from a 32-byte seed.
func PublicFromSeed(seed []byte) (pub []byte, fp string, err error) {
	if len(seed) != recoverySeedSize {
		return nil, "", fmt.Errorf("recovery key: seed must be %d bytes", recoverySeedSize)
	}
	priv, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, "", fmt.Errorf("recovery key: x25519: %w", err)
	}
	pub = priv.PublicKey().Bytes()
	return pub, Fingerprint(pub), nil
}

// Fingerprint computes the 16-hex-character fingerprint of an X25519 public key.
func Fingerprint(pub []byte) string {
	h := sha256.New()
	h.Write([]byte("aircreach-recovery-fp"))
	h.Write(pub)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// EncodeBech32 encodes a 32-byte seed as a 64-character airk1... BIP-173 string.
func (c *RecoveryCodec) EncodeBech32(seed []byte) (string, error) {
	return EncodeBech32(seed)
}

// EncodeBech32 encodes a 32-byte seed as a 64-character airk1... BIP-173 string.
func EncodeBech32(seed []byte) (string, error) {
	if len(seed) != recoverySeedSize {
		return "", fmt.Errorf("recovery key: seed must be %d bytes", recoverySeedSize)
	}
	payload := make([]byte, 1+recoverySeedSize)
	payload[0] = recoveryCarrierVer
	copy(payload[1:], seed)
	defer clear(payload)
	groups, err := convertBits(payload, 8, 5, true)
	if err != nil {
		return "", err
	}
	defer clear(groups)
	return bech32Encode(recoveryHRP, groups)
}

// DecodeBech32 decodes an airk1... BIP-173 string into its 32-byte seed.
func DecodeBech32(s string) ([]byte, error) {
	hrp, groups, err := bech32Decode(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("recovery key: %w", err)
	}
	if hrp != recoveryHRP {
		return nil, fmt.Errorf("recovery key: unexpected HRP %q", hrp)
	}
	payload, err := convertBits(groups, 5, 8, false)
	if err != nil {
		return nil, fmt.Errorf("recovery key: %w", err)
	}
	defer clear(payload)
	if len(payload) != 1+recoverySeedSize || payload[0] != recoveryCarrierVer {
		return nil, errors.New("recovery key: invalid carrier payload or version")
	}
	seed := make([]byte, recoverySeedSize)
	copy(seed, payload[1:])
	return seed, nil
}

// EncodeMnemonic encodes a 32-byte seed as a 24-word BIP-39 English mnemonic.
func (c *RecoveryCodec) EncodeMnemonic(seed []byte) (string, error) {
	return EncodeMnemonic(seed)
}

// EncodeMnemonic encodes a 32-byte seed as a 24-word BIP-39 English mnemonic.
func EncodeMnemonic(seed []byte) (string, error) {
	if len(seed) != recoverySeedSize {
		return "", fmt.Errorf("recovery key: seed must be %d bytes", recoverySeedSize)
	}
	sum := sha256.Sum256(seed)
	var bits [33]byte
	copy(bits[:32], seed)
	bits[32] = sum[0]
	defer clear(bits[:])

	words := make([]string, 24)
	for i := 0; i < 24; i++ {
		idx := extract11Bits(bits[:], i*11)
		words[i] = bip39EnglishWords[idx]
	}
	return strings.Join(words, " "), nil
}

// DecodeMnemonic validates and decodes a 24-word BIP-39 English mnemonic into its 32-byte seed.
func DecodeMnemonic(s string) ([]byte, error) {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(s)))
	if len(fields) != 24 {
		return nil, fmt.Errorf("recovery mnemonic: expected 24 words, got %d", len(fields))
	}
	var bits [33]byte
	defer clear(bits[:])
	for i, w := range fields {
		idx, ok := bip39EnglishIndex[w]
		if !ok {
			return nil, fmt.Errorf("recovery mnemonic: unknown word at position %d", i+1)
		}
		put11Bits(bits[:], i*11, idx)
	}
	sum := sha256.Sum256(bits[:32])
	if bits[32] != sum[0] {
		return nil, errors.New("recovery mnemonic: checksum mismatch")
	}
	seed := make([]byte, recoverySeedSize)
	copy(seed, bits[:32])
	return seed, nil
}

func extract11Bits(buf []byte, bitOffset int) int {
	val := 0
	for b := 0; b < 11; b++ {
		pos := bitOffset + b
		bit := (buf[pos/8] >> uint(7-(pos%8))) & 1
		val = (val << 1) | int(bit)
	}
	return val
}

func put11Bits(buf []byte, bitOffset int, val int) {
	for b := 0; b < 11; b++ {
		pos := bitOffset + b
		bit := byte((val >> uint(10-b)) & 1)
		buf[pos/8] |= bit << uint(7-(pos%8))
	}
}

// WrapPassphrase protects a 32-byte seed with Argon2id + XChaCha20-Poly1305 into airkp1:<base64url>.
func (c *RecoveryCodec) WrapPassphrase(seed, passphrase []byte) (string, error) {
	if len(seed) != recoverySeedSize {
		return "", fmt.Errorf("recovery key: seed must be %d bytes", recoverySeedSize)
	}
	if len(passphrase) == 0 {
		return "", errors.New("recovery key: passphrase must not be empty")
	}
	salt := c.IDs.Secret(protectedSaltSize)
	nonce := c.IDs.Secret(protectedNonceSize)
	defer clear(salt)
	defer clear(nonce)

	var hdr [protectedHeaderSize]byte
	hdr[0] = recoveryCarrierVer
	binary.BigEndian.PutUint32(hdr[1:5], argonMemoryKiB)
	binary.BigEndian.PutUint32(hdr[5:9], argonTime)
	hdr[9] = argonThreads

	key := argon2.IDKey(passphrase, salt, argonTime, argonMemoryKiB, argonThreads, chacha20poly1305.KeySize)
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}
	sealed := aead.Seal(nil, nonce, seed, hdr[:])

	out := make([]byte, 0, protectedTotalSize)
	out = append(out, hdr[:]...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return protectedPrefix + base64.RawURLEncoding.EncodeToString(out), nil
}

// UnwrapPassphrase decrypts an airkp1:<base64url> protected carrier using passphrase.
func UnwrapPassphrase(encoded string, passphrase []byte) ([]byte, error) {
	s := strings.TrimSpace(encoded)
	if !strings.HasPrefix(s, protectedPrefix) {
		return nil, errors.New("recovery key: missing airkp1 prefix")
	}
	if len(passphrase) == 0 {
		return nil, errors.New("recovery key: passphrase is required to unwrap protected key")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, protectedPrefix))
	if err != nil {
		return nil, fmt.Errorf("recovery key: invalid base64url: %w", err)
	}
	if len(raw) != protectedTotalSize {
		return nil, fmt.Errorf("recovery key: invalid protected payload length %d", len(raw))
	}
	if raw[0] != recoveryCarrierVer {
		return nil, errors.New("recovery key: unsupported protected carrier version")
	}
	mem := binary.BigEndian.Uint32(raw[1:5])
	tm := binary.BigEndian.Uint32(raw[5:9])
	threads := raw[9]
	if mem < argonMinMemoryKiB || mem > argonMaxMemoryKiB || tm < 1 || tm > argonMaxTime || threads < 1 || threads > argonMaxThreads {
		return nil, errors.New("recovery key: KDF parameters outside safe bounds")
	}
	hdr := raw[:protectedHeaderSize]
	salt := raw[protectedHeaderSize : protectedHeaderSize+protectedSaltSize]
	nonce := raw[protectedHeaderSize+protectedSaltSize : protectedHeaderSize+protectedSaltSize+protectedNonceSize]
	sealed := raw[protectedHeaderSize+protectedSaltSize+protectedNonceSize:]

	key := argon2.IDKey(passphrase, salt, tm, mem, threads, chacha20poly1305.KeySize)
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	seed, err := aead.Open(nil, nonce, sealed, hdr)
	if err != nil {
		return nil, errors.New("recovery key: wrong passphrase or corrupted protected key")
	}
	if len(seed) != recoverySeedSize {
		clear(seed)
		return nil, errors.New("recovery key: unexpected decrypted seed size")
	}
	return seed, nil
}

// ParseCarrier decodes an airkp1 protected carrier, an airk1 Bech32 carrier,
// or a 24-word BIP-39 English mnemonic into its 32-byte seed.
func ParseCarrier(text string, passphrase []byte) ([]byte, error) {
	s := strings.TrimSpace(text)
	switch {
	case strings.HasPrefix(s, protectedPrefix):
		return UnwrapPassphrase(s, passphrase)
	case strings.HasPrefix(strings.ToLower(s), recoveryHRP+"1"):
		if len(passphrase) > 0 {
			return nil, errors.New("recovery key: passphrase given for unprotected airk1 carrier")
		}
		return DecodeBech32(s)
	default:
		if len(passphrase) > 0 {
			return nil, errors.New("recovery key: passphrase given for unprotected mnemonic carrier")
		}
		return DecodeMnemonic(s)
	}
}
