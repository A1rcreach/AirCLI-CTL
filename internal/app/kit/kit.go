// Package kit holds what every application module shares: the call
// context, the handler type and error mapping to API codes.
package kit

import (
	"context"
	"errors"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
)

// Call is one authorized invocation.
type Call struct {
	Ctx    context.Context
	P      authz.Principal
	Params any
	// Emit sends an intermediate result on streaming operations.
	Emit func(v any) error
	// OpID is set by write handlers so the audit record can reference it.
	OpID string
}

// Handler implements one operation.
type Handler func(c *Call) (any, error)

// Handlers maps operations to handlers.
type Handlers map[api.Op]Handler

// Merge combines handler sets; duplicates are a programming error.
func Merge(sets ...Handlers) Handlers {
	out := Handlers{}
	for _, s := range sets {
		for op, h := range s {
			if _, dup := out[op]; dup {
				panic("duplicate handler for " + string(op))
			}
			out[op] = h
		}
	}
	return out
}

// coded is implemented by platform errors that know their API code
// (fsx.UnsafeError → AIR-UNSAFE, execx.Error → AIR-EXEC, systemd → AIR-UNIT…).
type coded interface{ AirCode() string }

// Map converts errors from lower layers into API errors.
func Map(err error) error {
	if err == nil {
		return nil
	}
	var ae *api.Error
	if errors.As(err, &ae) {
		return ae
	}
	var ve *validate.Error
	if errors.As(err, &ve) {
		return api.Errorf(api.CodeInvalid, "%s", ve.Msg)
	}
	switch {
	case errors.Is(err, ports.ErrNotFound):
		return api.Errorf(api.CodeNotFound, "%v", err)
	case errors.Is(err, ports.ErrConflict):
		return api.Errorf(api.CodeConflict, "%v", err)
	}
	var ce coded
	if errors.As(err, &ce) {
		return api.Errorf(api.Code(ce.AirCode()), "%v", err)
	}
	return api.Errorf(api.CodeInternal, "%v", err)
}

// Denied builds an AIR-DENIED error.
func Denied(format string, a ...any) error { return api.Errorf(api.CodeDenied, format, a...) }

// Invalid builds an AIR-INVALID error.
func Invalid(format string, a ...any) error { return api.Errorf(api.CodeInvalid, format, a...) }

// Unsafe builds an AIR-UNSAFE error.
func Unsafe(format string, a ...any) error { return api.Errorf(api.CodeUnsafe, format, a...) }

// NotFound builds an AIR-NOTFOUND error.
func NotFound(format string, a ...any) error { return api.Errorf(api.CodeNotFound, format, a...) }

// Conflict builds an AIR-CONFLICT error.
func Conflict(format string, a ...any) error { return api.Errorf(api.CodeConflict, format, a...) }

// Publisher records an event and wakes followers.
type Publisher interface {
	Publish(ctx context.Context, kind, subject, data string)
}

// Env is configuration shared by the use-case modules.
type Env struct {
	Layout   layout.Layout
	OpsUser  string
	OpsGroup string
	Now      func() time.Time
	Events   Publisher
}

// Errorf builds an API error with an explicit code.
func Errorf(code api.Code, format string, a ...any) error { return api.Errorf(code, format, a...) }
