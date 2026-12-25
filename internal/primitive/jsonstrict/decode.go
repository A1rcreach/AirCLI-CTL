// Package jsonstrict decodes JSON of the current model: unknown fields,
// duplicate keys at any nesting depth (including after Unicode escape decoding),
// trailing data and empty input are errors. Wire DecodeStrict keeps its own
// empty-input rule and then calls Decode.
package jsonstrict

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const maxNestingDepth = 1024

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

// Decode reads one JSON value into dst. Empty input, unknown fields, duplicate
// keys at any depth, and trailing tokens fail.
func Decode(raw []byte, dst any) error {
	if err := checkUniqueKeys(raw); err != nil {
		return err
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

// ObjectKeys validates that raw is a single JSON object with no duplicate keys
// at any nesting depth and no trailing data, and returns its top-level keys.
func ObjectKeys(raw []byte) (map[string]bool, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, &Error{err: fmt.Errorf("empty JSON")}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, &Error{err: err}
	}
	if tok != json.Delim('{') {
		return nil, &Error{err: fmt.Errorf("want one JSON object")}
	}
	keys, err := checkObject(dec, 1)
	if err != nil {
		return nil, &Error{err: err}
	}
	if _, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, &Error{err: err}
		}
		return nil, &Error{err: fmt.Errorf("trailing data")}
	}
	return keys, nil
}

func checkUniqueKeys(raw []byte) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return &Error{err: fmt.Errorf("empty JSON")}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return &Error{err: err}
	}
	if err := checkValue(dec, tok, 0); err != nil {
		return &Error{err: err}
	}
	if _, err := dec.Token(); err != io.EOF {
		if err != nil {
			return &Error{err: err}
		}
		return &Error{err: fmt.Errorf("trailing data")}
	}
	return nil
}

func checkValue(dec *json.Decoder, tok json.Token, depth int) error {
	if depth > maxNestingDepth {
		return fmt.Errorf("JSON nesting depth exceeds %d", maxNestingDepth)
	}
	switch tok {
	case json.Delim('{'):
		_, err := checkObject(dec, depth+1)
		return err
	case json.Delim('['):
		return checkArray(dec, depth+1)
	default:
		return nil
	}
}

func checkObject(dec *json.Decoder, depth int) (map[string]bool, error) {
	if depth > maxNestingDepth {
		return nil, fmt.Errorf("JSON nesting depth exceeds %d", maxNestingDepth)
	}
	seen := make(map[string]bool)
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, ok := ktok.(string)
		if !ok {
			return nil, fmt.Errorf("expected string object key")
		}
		if seen[k] {
			return nil, fmt.Errorf("duplicate key %q", k)
		}
		seen[k] = true
		vtok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if err := checkValue(dec, vtok, depth); err != nil {
			return nil, err
		}
	}
	end, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if end != json.Delim('}') {
		return nil, fmt.Errorf("expected closing brace")
	}
	return seen, nil
}

func checkArray(dec *json.Decoder, depth int) error {
	if depth > maxNestingDepth {
		return fmt.Errorf("JSON nesting depth exceeds %d", maxNestingDepth)
	}
	for dec.More() {
		vtok, err := dec.Token()
		if err != nil {
			return err
		}
		if err := checkValue(dec, vtok, depth); err != nil {
			return err
		}
	}
	end, err := dec.Token()
	if err != nil {
		return err
	}
	if end != json.Delim(']') {
		return fmt.Errorf("expected closing bracket")
	}
	return nil
}
