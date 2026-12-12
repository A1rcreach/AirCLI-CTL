// Package ids implements port.IDs with crypto/rand. It is the only
// production package that imports crypto/rand (archtest rule ids).
package ids

import (
	"crypto/rand"
	"encoding/hex"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Layout of New: a UTC second, then 64 random bits.
const stamp = "20060102T150405"

// Random generates identifiers from crypto/rand and the injected clock.
type Random struct{ Clock port.Clock }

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
