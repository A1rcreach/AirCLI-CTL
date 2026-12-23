// Package keyset provides zero-dependency encoding and validation for ordered
// "<ts>:<id>" keyset pagination cursors.
package keyset

import (
	"errors"
	"strconv"
	"strings"
)

// DefaultMaxIDLen bounds the ID component when Parse is called with maxIDLen <= 0.
const DefaultMaxIDLen = 128

// ErrInvalidCursor is returned when a raw keyset cursor is malformed.
var ErrInvalidCursor = errors.New("invalid keyset cursor")

// Cursor is an ordered pagination cursor composed of a non-negative timestamp
// and a non-empty tie-breaker ID.
type Cursor struct {
	TS int64
	ID string
}

// String encodes the cursor in "<ts>:<id>" form.
func (c Cursor) String() string {
	return Format(c.TS, c.ID)
}

// Format encodes (ts, id) into "<ts>:<id>".
func Format(ts int64, id string) string {
	return strconv.FormatInt(ts, 10) + ":" + id
}

// Parse validates and decodes a "<ts>:<id>" cursor.
// It rejects empty strings, missing separators, negative or non-decimal
// timestamps, empty IDs, IDs longer than maxIDLen (defaulting to
// DefaultMaxIDLen when maxIDLen <= 0), and IDs containing control characters.
func Parse(raw string, maxIDLen int) (Cursor, error) {
	if raw == "" {
		return Cursor{}, ErrInvalidCursor
	}
	if maxIDLen <= 0 {
		maxIDLen = DefaultMaxIDLen
	}
	tsStr, id, ok := strings.Cut(raw, ":")
	if !ok || tsStr == "" || id == "" || len(id) > maxIDLen {
		return Cursor{}, ErrInvalidCursor
	}
	for i := 0; i < len(tsStr); i++ {
		if tsStr[i] < '0' || tsStr[i] > '9' {
			return Cursor{}, ErrInvalidCursor
		}
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || ts < 0 {
		return Cursor{}, ErrInvalidCursor
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] == 0x7f {
			return Cursor{}, ErrInvalidCursor
		}
	}
	return Cursor{TS: ts, ID: id}, nil
}
