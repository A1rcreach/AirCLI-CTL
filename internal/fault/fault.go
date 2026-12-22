// Package fault defines the error kinds every layer reports. Code below
// the API never builds wire errors: it returns (or wraps) one of these
// kinds, and the dispatcher maps the kind to an API code exactly once.
package fault

import (
	"errors"
	"fmt"
	"strings"
)

// Kind is an error kind; a Kind is itself an error, so errors.Is(err,
// fault.NotFound) tests the kind of any wrapped error.
type Kind string

func (k Kind) Error() string { return string(k) }

// The kinds.
const (
	Invalid       Kind = "invalid input"
	SafetyCheck   Kind = "safety check failed"
	Denied        Kind = "denied"
	NotFound      Kind = "not found"
	Conflict      Kind = "conflict"
	Unsupported   Kind = "not supported"
	ServiceFailed Kind = "service failed"
	CommandFailed Kind = "command failed"
	// Internal is a fault of airctl itself (a recovered panic): never the
	// caller's doing.
	Internal Kind = "internal error"
)

// Kinds lists every kind, most specific first (KindOf reports the first
// match).
var Kinds = []Kind{SafetyCheck, Invalid, Denied, NotFound, Conflict, Unsupported, ServiceFailed, CommandFailed, Internal}

type kinded struct {
	kind Kind
	msg  string
	err  error // wrapped cause, if any
}

func (e *kinded) Error() string { return e.msg }

func (e *kinded) Is(target error) bool { return target == e.kind }

func (e *kinded) Unwrap() error { return e.err }

// New returns an error of kind k with a formatted message. A %w verb
// wraps its operand as usual. The message is a diagnostic; the
// dispatcher maps an unadorned fault to the kind-level err.detail.* text.
func New(k Kind, format string, a ...any) error {
	err := fmt.Errorf(format, a...)
	return &kinded{kind: k, msg: err.Error(), err: errors.Unwrap(err)}
}

// user is a fault that names the user-facing catalog text. The
// diagnostic stays in Error() for logs and audit.
type user struct {
	kind Kind
	key  string
	args map[string]string
	diag string
	err  error
}

func (e *user) Error() string { return e.diag }

func (e *user) Is(target error) bool { return target == e.kind }

func (e *user) Unwrap() error { return e.err }

// User returns an error of kind k whose user-facing text is the catalog
// key (err.detail.*) and args. format and a are the diagnostic kept for
// logs and audit; a %w verb wraps its operand as usual.
func User(k Kind, key string, args map[string]string, format string, a ...any) error {
	if !strings.HasPrefix(key, "err.detail.") {
		panic("fault.User: key " + key + " is not an err.detail.* catalog key")
	}
	err := fmt.Errorf(format, a...)
	diag := err.Error()
	if diag == "" {
		diag = key
	}
	return &user{kind: k, key: key, args: args, diag: diag, err: errors.Unwrap(err)}
}

// UserText is the catalog key and args User attached to err.
func UserText(err error) (key string, args map[string]string, ok bool) {
	var u *user
	if errors.As(err, &u) && u.key != "" {
		return u.key, u.args, true
	}
	return "", nil, false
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
