// Package cursor provides an opaque, versioned pagination cursor for
// time-ordered streams where multiple entries may share the same nanosecond
// timestamp. Callers treat the encoded token as an opaque string; decoding
// enforces strict version, format, bounds, and canonical round-trip checks
// with zero legacy cursor compatibility.
package cursor

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
)

const (
	// Version is the current cursor wire format version.
	Version = 1
	// MaxKeyLen bounds the optional tie-breaker key in bytes.
	MaxKeyLen = 64
	// MaxEncodedLen bounds the encoded opaque cursor string in bytes.
	MaxEncodedLen = 256

	prefix    = "cur_"
	rawPrefix = "1:"
)

// ErrInvalidCursor is returned when an encoded cursor fails version, format,
// canonicality, or bounds validation.
var ErrInvalidCursor = errors.New("cursor: invalid cursor")

// Token is the decoded position of the last delivered entry in a time-ordered
// stream.
//
// AtNano is the entry's Unix timestamp in nanoseconds (>= 0).
// Seq is the 1-based ordinal of the entry among all entries sharing AtNano
// (>= 1), so resuming skips all entries with at < AtNano and the first Seq
// entries at AtNano.
// Key is an optional printable-ASCII tie-breaker (no ':' or control bytes).
type Token struct {
	AtNano int64
	Seq    uint64
	Key    string
}

// Encode validates t and encodes it as a canonical opaque cursor string.
func Encode(t Token) (string, error) {
	if err := validateToken(t); err != nil {
		return "", err
	}
	plain := formatPlain(t)
	enc := prefix + base64.RawURLEncoding.EncodeToString([]byte(plain))
	if len(enc) > MaxEncodedLen {
		return "", ErrInvalidCursor
	}
	return enc, nil
}

// Decode strictly validates and decodes an opaque cursor string produced by Encode.
func Decode(raw string) (Token, error) {
	if len(raw) <= len(prefix) || len(raw) > MaxEncodedLen || !strings.HasPrefix(raw, prefix) {
		return Token{}, ErrInvalidCursor
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw[len(prefix):])
	if err != nil {
		return Token{}, ErrInvalidCursor
	}
	plain := string(decoded)
	if !strings.HasPrefix(plain, rawPrefix) {
		return Token{}, ErrInvalidCursor
	}
	rest := plain[len(rawPrefix):]
	atStr, rem, ok := strings.Cut(rest, ":")
	if !ok {
		return Token{}, ErrInvalidCursor
	}
	seqStr, key, ok := strings.Cut(rem, ":")
	if !ok {
		return Token{}, ErrInvalidCursor
	}
	if !isCanonicalUint(atStr) || !isCanonicalUint(seqStr) {
		return Token{}, ErrInvalidCursor
	}
	atNano, err := strconv.ParseInt(atStr, 10, 64)
	if err != nil || atNano < 0 {
		return Token{}, ErrInvalidCursor
	}
	seq, err := strconv.ParseUint(seqStr, 10, 64)
	if err != nil || seq == 0 {
		return Token{}, ErrInvalidCursor
	}
	tok := Token{AtNano: atNano, Seq: seq, Key: key}
	if err := validateToken(tok); err != nil {
		return Token{}, ErrInvalidCursor
	}
	// Reject non-canonical base64 trailing bits or unexpected encoding variants.
	canonical, err := Encode(tok)
	if err != nil || canonical != raw {
		return Token{}, ErrInvalidCursor
	}
	return tok, nil
}

// After reports whether an item at atNano with 1-based same-nanosecond ordinal
// sameNanoOrdinal comes strictly after this cursor.
func (t Token) After(atNano int64, sameNanoOrdinal uint64) bool {
	if atNano != t.AtNano {
		return atNano > t.AtNano
	}
	return sameNanoOrdinal > t.Seq
}

func validateToken(t Token) error {
	if t.AtNano < 0 || t.Seq == 0 || len(t.Key) > MaxKeyLen {
		return ErrInvalidCursor
	}
	for i := 0; i < len(t.Key); i++ {
		c := t.Key[i]
		if c < 0x20 || c >= 0x7f || c == ':' {
			return ErrInvalidCursor
		}
	}
	return nil
}

func formatPlain(t Token) string {
	return rawPrefix + strconv.FormatInt(t.AtNano, 10) + ":" + strconv.FormatUint(t.Seq, 10) + ":" + t.Key
}

func isCanonicalUint(s string) bool {
	if s == "" {
		return false
	}
	if len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
