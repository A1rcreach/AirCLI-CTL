// Package argon2id implements port.Passwords with argon2id in the PHC
// string format ($argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>).
package argon2id

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// Hasher holds the cost parameters and the salt source (ids.IDs: the
// only producer of random values).
type Hasher struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
	IDs     ids.IDs
}

// New follows the RFC 9106 second recommendation (64 MiB, t=3).
func New(ids ids.IDs) Hasher { return Hasher{Memory: 64 << 10, Time: 3, Threads: 2, IDs: ids} }

var _ port.Passwords = Hasher{}

var b64 = base64.RawStdEncoding

// Hash returns a PHC string with a fresh 16-byte salt.
func (h Hasher) Hash(password string) (string, error) {
	salt, err := hex.DecodeString(h.IDs.Token())
	if err != nil || len(salt) < 16 {
		return "", errors.New("salt source failed")
	}
	salt = salt[len(salt)-16:]
	key := argon2.IDKey([]byte(password), salt, h.Time, h.Memory, h.Threads, 32)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, h.Memory, h.Time, h.Threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// Verify checks a password against a PHC string in constant time.
func (Hasher) Verify(hash, password string) bool {
	p, salt, key, err := parse(hash)
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, uint32(len(key)))
	return subtle.ConstantTimeCompare(got, key) == 1
}

func parse(s string) (Hasher, []byte, []byte, error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return Hasher{}, nil, nil, errors.New("not an argon2id hash")
	}
	var h Hasher
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &h.Memory, &h.Time, &h.Threads); err != nil || h.Memory == 0 || h.Memory > 1<<20 || h.Time == 0 || h.Time > 16 || h.Threads == 0 || h.Threads > 8 {
		return Hasher{}, nil, nil, errors.New("bad argon2id parameters")
	}
	salt, err := b64.DecodeString(parts[4])
	if err != nil {
		return Hasher{}, nil, nil, err
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil || len(key) < 16 {
		return Hasher{}, nil, nil, errors.New("bad argon2id key")
	}
	return h, salt, key, nil
}
