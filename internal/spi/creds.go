package spi

import "context"

// Creds encrypts secret material for systemd (systemd-creds). Plaintext
// is passed as []byte and only ever written to the tool's stdin; the
// ciphertext comes back on stdout and is stored by the caller.
type Creds interface {
	// Encrypt returns the encrypted credential for plaintext.
	Encrypt(ctx context.Context, plaintext []byte) ([]byte, error)
	// Check proves ciphertext decrypts on this host without returning
	// the value.
	Check(ctx context.Context, ciphertext []byte) error
	// Open decrypts ciphertext. Only the host agent's link CA key is ever
	// opened (archtest rule creds-open: app/linkca alone calls it).
	Open(ctx context.Context, ciphertext []byte) ([]byte, error)
	// KeyMode is the key the credentials are bound to ("host").
	KeyMode() string
}
