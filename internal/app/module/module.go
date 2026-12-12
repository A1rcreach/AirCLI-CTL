// Package module holds what every application module shares: the call
// context (with its authorization Grant), the operation table entry
// (OpDef), the contract a module declares to the composition root
// (Contract), and the small interfaces modules collaborate through.
package module

import (
	"context"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Call is one authorized invocation. Grant is the only proof of
// authorization; modules never decide roles themselves (they cannot see
// app/authz). Read operations shape their output by Grant.Decision.Scope.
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

// Receipt is the result of a handler whose effect must follow its reply:
// the dispatcher sends Result first and then runs Then in the background
// (detached from the request), e.g. restarting the CTL service a web
// request came through.
type Receipt struct {
	Result any
	Then   func(ctx context.Context)
}

// Handler implements one operation.
type Handler func(c *Call) (any, error)

// ResourceLoader loads the facts policy needs about the target of a
// request, before evaluation, through the module's own repositories (or
// another module's provided query). The subject is passed so a request
// naming nobody can target the caller's own resources ("my keys");
// loaders never decide access. A write handler re-checks the revision it
// was authorized at (Stale), so the loader's read need not share the
// handler's transaction.
type ResourceLoader func(ctx context.Context, s access.Subject, params any) (access.Resource, error)

// NoResource is the loader of operations about nothing in particular.
func NoResource(context.Context, access.Subject, any) (access.Resource, error) {
	return access.Resource{Kind: access.None}, nil
}

// SystemResource is the loader of host-wide operations.
func SystemResource(context.Context, access.Subject, any) (access.Resource, error) {
	return access.Resource{Kind: access.System}, nil
}

// Stale reports a write whose target moved between authorization and
// Begin (the client retries and is authorized again).
func Stale(g access.Grant, current int64) error {
	if g.Resource.Revision != current {
		return fault.New(fault.Conflict, "%s %s changed after authorization (revision %d, authorized %d)", g.Resource.Kind, g.Resource.Name, current, g.Resource.Revision)
	}
	return nil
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
	Clock    port.Clock
	IDs      port.IDs
	Events   event.Publisher
	Notifier Notifier
	// CredExec is the airctl binary units run as the credential launcher
	// (its stable path, not a versioned one).
	CredExec string
}

// Now reads the injected clock.
func (e Env) Now() time.Time { return e.Clock.Now() }

// Notify hands a draft to the notifier, if one is wired.
func (e Env) Notify(ctx context.Context, d notify.Draft) {
	if e.Notifier != nil {
		e.Notifier.Notify(ctx, d)
	}
}

// Ops is the ops identity plain services run as.
func (e Env) Ops() service.Identity { return service.Identity{User: e.OpsUser, Group: e.OpsGroup} }
