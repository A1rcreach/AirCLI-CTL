package sqlite

import (
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

var (
	// ErrUint64Overflow is returned when a uint64 exceeds SQLite's signed int64 max.
	ErrUint64Overflow = errors.New("sqlite: uint64 exceeds int64 range")
	// ErrUint64Corrupt is returned when a stored integer column is negative or non-integer.
	ErrUint64Corrupt = errors.New("sqlite: corrupt uint64 column value")
)

// JSONCol is a typed SQLite TEXT JSON column codec that uses strict decoding
// and never silently folds corrupt JSON into an empty value.
type JSONCol[T any] struct {
	Val   T
	Empty string
}

// EncodeJSON marshals v to JSON, returning empty (e.g. "{}" or "[]") when v
// marshals to JSON null. Marshal errors are always returned.
func EncodeJSON[T any](v T, empty string) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("sqlite: encode json column: %w", err)
	}
	if string(b) == "null" {
		if empty != "" {
			return empty, nil
		}
		return "null", nil
	}
	return string(b), nil
}

// DecodeJSON strictly decodes raw into T. An empty string returns fallback;
// any malformed or type-mismatched JSON returns an explicit error.
func DecodeJSON[T any](raw string, fallback T) (T, error) {
	if raw == "" {
		return fallback, nil
	}
	var out T
	if err := jsonstrict.Decode([]byte(raw), &out); err != nil {
		return fallback, fmt.Errorf("sqlite: corrupt json column: %w", err)
	}
	return out, nil
}

// Value implements driver.Valuer.
func (c JSONCol[T]) Value() (driver.Value, error) {
	return EncodeJSON(c.Val, c.Empty)
}

// Scan implements sql.Scanner.
func (c *JSONCol[T]) Scan(src any) error {
	var raw string
	switch v := src.(type) {
	case nil:
		var zero T
		c.Val = zero
		return nil
	case string:
		raw = v
	case []byte:
		raw = string(v)
	default:
		return fmt.Errorf("sqlite: json column expects text, got %T", src)
	}
	val, err := DecodeJSON(raw, c.Val)
	if err != nil {
		return err
	}
	c.Val = val
	return nil
}

// Uint64Col is a lossless SQLite INTEGER codec for uint64 values within
// [0, math.MaxInt64], rejecting silent overflow on write and negative/corrupt
// values on read.
type Uint64Col struct {
	V uint64
}

// EncodeUint64 validates v <= math.MaxInt64 and returns its int64 representation.
func EncodeUint64(v uint64) (int64, error) {
	if v > math.MaxInt64 {
		return 0, fmt.Errorf("%w: %d", ErrUint64Overflow, v)
	}
	return int64(v), nil
}

// EncodeUint64Ptr validates an optional *uint64 for SQLite INTEGER storage.
func EncodeUint64Ptr(p *uint64) (sql.Null[int64], error) {
	if p == nil {
		return sql.Null[int64]{}, nil
	}
	v, err := EncodeUint64(*p)
	if err != nil {
		return sql.Null[int64]{}, err
	}
	return sql.Null[int64]{V: v, Valid: true}, nil
}

// DecodeUint64 converts a non-negative int64 from SQLite into uint64.
func DecodeUint64(raw int64) (uint64, error) {
	if raw < 0 {
		return 0, fmt.Errorf("%w: negative value %d", ErrUint64Corrupt, raw)
	}
	return uint64(raw), nil
}

// DecodeUint64Null converts a nullable SQLite INTEGER into *uint64, returning
// an error if the stored value is negative.
func DecodeUint64Null(n sql.Null[int64]) (*uint64, error) {
	if !n.Valid {
		return nil, nil
	}
	v, err := DecodeUint64(n.V)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// DecodeUint64FromFloat converts a nullable SQLite REAL aggregate (e.g. AVG)
// into *uint64, rejecting negative, NaN, Inf, or out-of-range values.
func DecodeUint64FromFloat(n sql.Null[float64]) (*uint64, error) {
	if !n.Valid {
		return nil, nil
	}
	if math.IsNaN(n.V) || math.IsInf(n.V, 0) || n.V < 0 {
		return nil, fmt.Errorf("%w: invalid float %v", ErrUint64Corrupt, n.V)
	}
	// float64(MaxInt64) rounds to 2^63, so a strict ">" check would accept
	// 2^63 and return an overflowing uint64 with a nil error. Reject any
	// value that is not strictly below that float.
	if n.V >= float64(math.MaxInt64) {
		return nil, fmt.Errorf("%w: float %v", ErrUint64Overflow, n.V)
	}
	v := uint64(n.V + 0.5)
	if v > math.MaxInt64 {
		return nil, fmt.Errorf("%w: float %v", ErrUint64Overflow, n.V)
	}
	return &v, nil
}

// AddUint64Checked adds two uint64 values and guarantees the sum fits in
// SQLite's non-negative int64 range without wrap-around.
func AddUint64Checked(a, b uint64) (uint64, error) {
	if a > math.MaxInt64 || b > math.MaxInt64 || a > uint64(math.MaxInt64)-b {
		return 0, fmt.Errorf("%w: %d + %d", ErrUint64Overflow, a, b)
	}
	return a + b, nil
}

// Value implements driver.Valuer.
func (c Uint64Col) Value() (driver.Value, error) {
	return EncodeUint64(c.V)
}

// Scan implements sql.Scanner.
func (c *Uint64Col) Scan(src any) error {
	switch v := src.(type) {
	case int64:
		u, err := DecodeUint64(v)
		if err != nil {
			return err
		}
		c.V = u
		return nil
	default:
		return fmt.Errorf("%w: unexpected type %T", ErrUint64Corrupt, src)
	}
}
