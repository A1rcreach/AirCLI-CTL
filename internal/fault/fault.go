// Package fault defines the error kinds every layer reports. Code below
// the API never builds wire errors: it returns (or wraps) one of these
// kinds, and the dispatcher maps the kind to an API code exactly once.
package fault

import (
	"errors"
	"fmt"
)

// Kind is an error kind; a Kind is itself an error, so errors.Is(err,
// fault.NotFound) tests the kind of any wrapped error.
type Kind string

func (k Kind) Error() string { return string(k) }

// The kinds.
const (
	Invalid     Kind = "invalid input"
	Unsafe      Kind = "unsafe"
	Denied      Kind = "denied"
	NotFound    Kind = "not found"
	Conflict    Kind = "conflict"
	Unsupported Kind = "not supported"
	Unit        Kind = "unit failed"
	Exec        Kind = "command failed"
	// NotInstalled: what the request acts on has to be installed first
	// (the gateway before gateway apply).
	NotInstalled Kind = "not installed"
	// Internal is a fault of airctl itself (a recovered panic): never the
	// caller's doing.
	Internal Kind = "internal error"
)

// Kinds lists every kind, most specific first (KindOf reports the first
// match).
var Kinds = []Kind{Unsafe, Invalid, Denied, NotFound, Conflict, Unsupported, NotInstalled, Unit, Exec, Internal}

type kinded struct {
	kind Kind
	msg  string
	err  error // wrapped cause, if any
}

func (e *kinded) Error() string { return e.msg }

func (e *kinded) Is(target error) bool { return target == e.kind }

func (e *kinded) Unwrap() error { return e.err }

// New returns an error of kind k with a formatted message. A %w verb
// wraps its operand as usual.
func New(k Kind, format string, a ...any) error {
	err := fmt.Errorf(format, a...)
	return &kinded{kind: k, msg: err.Error(), err: errors.Unwrap(err)}
}

// KindOf reports the kind of err ("" when it has none).
func KindOf(err error) Kind {
	for _, k := range Kinds {
		if errors.Is(err, k) {
			return k
		}
	}
	return ""
}

// reasoned is a failure whose real reason is kept for the audit only:
// the caller sees the wrapped error alone.
type reasoned struct {
	error
	reason string
}

func (e *reasoned) Unwrap() error { return e.error }

// WithReason attaches the real reason of err (a fixed word) for the
// audit record; the error's kind and text stay those of err.
func WithReason(err error, reason string) error { return &reasoned{err, reason} }

// ReasonOf is the reason WithReason attached to err ("" = none).
func ReasonOf(err error) string {
	var r *reasoned
	if errors.As(err, &r) {
		return r.reason
	}
	return ""
}
