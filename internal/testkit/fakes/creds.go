package fakes

import (
	"bytes"
	"context"
	"errors"
	"sync"
)

// Creds is a fake systemd-creds: the "ciphertext" is the value XORed
// with a key behind a header, so it never contains the plaintext.
type Creds struct {
	mu        sync.Mutex
	FailCheck bool
	Encrypted int
}

var credHeader = []byte("FAKECRED\n")

func xor(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = c ^ 0x5a
	}
	return out
}

// Encrypt implements port.Creds.
func (c *Creds) Encrypt(_ context.Context, plaintext []byte) ([]byte, error) {
	c.mu.Lock()
	c.Encrypted++
	c.mu.Unlock()
	return append(append([]byte{}, credHeader...), xor(plaintext)...), nil
}

// Check implements port.Creds.
func (c *Creds) Check(_ context.Context, ciphertext []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.FailCheck || !bytes.HasPrefix(ciphertext, credHeader) {
		return errors.New("credential does not decrypt")
	}
	return nil
}

// Open implements port.Creds.
func (c *Creds) Open(_ context.Context, ciphertext []byte) ([]byte, error) {
	if !bytes.HasPrefix(ciphertext, credHeader) {
		return nil, errors.New("credential does not decrypt")
	}
	return xor(bytes.TrimPrefix(ciphertext, credHeader)), nil
}

// Decrypt returns the value (tests only).
func (c *Creds) Decrypt(ciphertext []byte) []byte {
	return xor(bytes.TrimPrefix(ciphertext, credHeader))
}

// KeyMode implements port.Creds.
func (c *Creds) KeyMode() string { return "host" }
