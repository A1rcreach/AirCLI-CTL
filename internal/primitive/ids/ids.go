// Package ids generates identifiers: request ids, journal operation ids,
// plan ids, scratch names, one-time tokens, secrets to seal. Nothing else
// builds random values (archtest rule ids): it is the only production
// package that imports crypto/rand; tests inject a deterministic fake.
package ids

import (
	"crypto/rand"
	"encoding/hex"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

// Layout of New: a UTC second, then 64 random bits.
const stamp = "20060102T150405"

// IDs generates identifiers.
type IDs interface {
	// New returns a fresh identifier that sorts by creation time:
	// "20261211T194200-0123456789abcdef" (UTC second, 64 random bits).
	New() string
	// Token returns an unguessable capability: 256 random bits as 64 hex
	// digits (one-time login links, session cookies).
	Token() string
	// Secret returns n random bytes for a value the caller seals at once
	// (cred.seal generate); the caller clears them.
	Secret(n int) []byte
}

// Random generates identifiers from crypto/rand and the injected clock.
type Random struct{ Clock clock.Clock }

// New returns "<UTC second>-<16 hex digits>".
func (r Random) New() string {
	return r.Clock.Now().UTC().Format(stamp) + "-" + random(8)
}

// Token returns 256 random bits as 64 hex digits.
func (Random) Token() string { return random(32) }

// Secret returns n random bytes.
func (Random) Secret(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// random returns n random bytes in hex. crypto/rand.Read never fails (the
// runtime aborts if the kernel source is unavailable).
func random(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
