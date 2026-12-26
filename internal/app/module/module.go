// Package module holds what every application module shares: the call
// context (with its authorization Grant), the operation table entry
// (OpDef), the contract a module declares to the composition root
// (Contract), and the small interfaces modules collaborate through.
package module

import (
	"context"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// Call is one authorized invocation. Grant is the only proof of
// authorization; modules never decide roles themselves (the grant comes
// from the control service). Field cropping is applied by the control plane.
type Call struct {
	Ctx     context.Context
	Subject access.Subject
	Grant   access.Grant
	Params  any
	// Emit sends an intermediate result on streaming operations.
	Emit func(v any) error
	// Recv reads the next session.input frame of a session operation
	// (an error once the client hung up or sent another frame).
	Recv func() (api.SessionInput, error)
	// OpID is set by write handlers so the audit record can reference it.
	OpID string
	// HostWrite is the journal capability handle provisioned exclusively by
	// the dispatcher for Journaled (HostWrite) operations. It is strictly
	// nil for Read and Local (bookkeeping) operations.
	HostWrite *HostWriteCap
}

// Receipt is the result of a handler whose effect must follow its reply:
// the dispatcher sends Result first and then runs Then in the background
// (detached from the request), e.g. restarting the control service a web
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

// Notifier is how any module produces a notification (implemented by
// app/notify and injected by core; modules never import app/notify).
type Notifier interface {
	Notify(ctx context.Context, d api.NotifyDraft)
}

// Env is configuration shared by the use-case modules.
type Env struct {
	Layout   layout.Layout
	OpsUser  string
	OpsGroup string
	Clock    clock.Clock
	IDs      ids.IDs
	Events   event.Publisher
	Notifier Notifier
	// CredExec is the airctl binary units run as the credential launcher
	// (its stable path, not a versioned one).
	CredExec string
}

// Now reads the injected clock.
func (e Env) Now() time.Time { return e.Clock.Now() }

// Notify hands a draft to the notifier, if one is wired.
func (e Env) Notify(ctx context.Context, d api.NotifyDraft) {
	if e.Notifier != nil {
		e.Notifier.Notify(ctx, d)
	}
}
