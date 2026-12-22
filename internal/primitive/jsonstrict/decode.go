// Package jsonstrict decodes JSON of the current model: unknown fields,
// trailing data and empty input are errors. Wire DecodeStrict keeps its
// own empty-input rule and then calls Decode.
package jsonstrict

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Error is a JSON identity failure.
type Error struct {
	err error
}

func (e *Error) Error() string { return e.err.Error() }

func (e *Error) Unwrap() error { return e.err }

// Is reports whether err is a jsonstrict decode failure.
func Is(err error) bool {
	var e *Error
	return errors.As(err, &e)
}

// Decode reads one JSON value into dst. Empty input, unknown fields and
// trailing tokens fail.
func Decode(raw []byte, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return &Error{err: fmt.Errorf("empty JSON")}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return &Error{err: err}
	}
	if dec.More() {
		return &Error{err: fmt.Errorf("trailing data")}
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return &Error{err: fmt.Errorf("trailing data")}
	}
	return nil
}
