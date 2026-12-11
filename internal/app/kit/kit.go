// Package kit holds what every application module shares: the call
// context (with its authorization Grant), the operation definition
// (resource loader + handler), error mapping to API codes, and the small
// interfaces modules collaborate through.
package kit

import (
	"context"
	"errors"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Call is one authorized invocation. Grant is the only proof of
// authorization; modules never decide roles themselves (they cannot see
// app/policy). Read operations shape their output by Grant.Decision.Scope.
type Call struct {
	Ctx     context.Context
	Subject access.Subject
	Grant   access.Grant
	Params  any
	// Emit sends an intermediate result on streaming operations.
	Emit func(v any) error
	// OpID is set by write handlers so the audit record can reference it.
	OpID string
}

// Handler implements one operation.
type Handler func(c *Call) (any, error)

// ResourceLoader loads the facts policy needs about the target of a
// request, inside the dispatcher's read transaction, before evaluation.
// The subject is passed so a request naming nobody can target the
// caller's own resources (e.g. "my keys"); loaders never decide access.
type ResourceLoader func(ctx context.Context, tx port.Tx, s access.Subject, params any) (access.Resource, error)

// OpDef defines one operation of a module.
type OpDef struct {
	Op       api.Op
	Resource ResourceLoader
	Handler  Handler
}

// NoResource is the loader of operations about nothing in particular.
func NoResource(context.Context, port.Tx, access.Subject, any) (access.Resource, error) {
	return access.Resource{Kind: access.None}, nil
}

// SystemResource is the loader of host-wide operations.
func SystemResource(context.Context, port.Tx, access.Subject, any) (access.Resource, error) {
	return access.Resource{Kind: access.System}, nil
}

// ServiceFacts loads the facts of a stored service (nil when absent).
func ServiceFacts(tx port.Tx, name string, ops service.Identity) (*service.Facts, error) {
	rec, err := tx.GetService(name)
	if errors.Is(err, port.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	kinds, err := Approvals(tx, name)
	if err != nil {
		return nil, err
	}
	f := service.Classify(rec, kinds, ops)
	return &f, nil
}

// Approvals lists the approval kinds a service holds.
func Approvals(tx port.Tx, name string) ([]string, error) {
	var out []string
	for _, k := range []string{service.ApprovalRunAs, service.ApprovalSandbox} {
		if _, err := tx.GetApproval(name, k); err == nil {
			out = append(out, k)
		} else if !errors.Is(err, port.ErrNotFound) {
			return nil, err
		}
	}
	return out, nil
}

// ServiceResource builds the resource of an operation on one service.
func ServiceResource(tx port.Tx, name string, ops service.Identity) (access.Resource, error) {
	f, err := ServiceFacts(tx, name, ops)
	if err != nil {
		return access.Resource{}, err
	}
	r := access.Resource{Kind: access.Service, Name: name, Service: f}
	if f != nil {
		r.Revision = f.Revision
	}
	return r, nil
}

// Stale reports a write whose target moved between authorization and
// Begin (the client retries and is authorized again).
func Stale(g access.Grant, current int64) error {
	if g.Resource.Revision != current {
		return Conflict("%s %s changed after authorization (revision %d, authorized %d)", g.Resource.Kind, g.Resource.Name, current, g.Resource.Revision)
	}
	return nil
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
		if ve.Unsafe {
			return api.Errorf(api.CodeUnsafe, "%s", ve.Msg)
		}
		return api.Errorf(api.CodeInvalid, "%s", ve.Msg)
	}
	switch {
	case errors.Is(err, port.ErrUnsupported):
		return api.Errorf(api.CodeUnsupported, "%v", err)
	case errors.Is(err, port.ErrNotFound):
		return api.Errorf(api.CodeNotFound, "%v", err)
	case errors.Is(err, port.ErrConflict):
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

// Notifier is how any module produces a notification (implemented by
// app/notify and injected by core; modules never import app/notify).
type Notifier interface {
	Notify(ctx context.Context, d notify.Draft)
}

// Env is configuration shared by the use-case modules.
type Env struct {
	Layout   layout.Layout
	OpsUser  string
	OpsGroup string
	Now      func() time.Time
	Events   Publisher
	Notifier Notifier
	// CredExec is the airctl binary units run as the credential launcher
	// (its stable path, not a versioned one).
	CredExec string
}

// Notify hands a draft to the notifier, if one is wired.
func (e Env) Notify(ctx context.Context, d notify.Draft) {
	if e.Notifier != nil {
		e.Notifier.Notify(ctx, d)
	}
}

// Ops is the ops identity plain services run as.
func (e Env) Ops() service.Identity { return service.Identity{User: e.OpsUser, Group: e.OpsGroup} }

// Errorf builds an API error with an explicit code.
func Errorf(code api.Code, format string, a ...any) error { return api.Errorf(code, format, a...) }
