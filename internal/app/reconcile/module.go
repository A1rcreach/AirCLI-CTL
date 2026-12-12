// Package reconcile is the desired-vs-actual use case: it observes every
// reconciled service through the ports (the service backends, /proc), compares with the pure domain/reconcile.Diff, offers plans bound
// to the observed state (reconcile.plan / reconcile.apply), and runs the
// convergence loop (periodic and signal-triggered) that reports drift and
// applies the corrections the auto policy permits.
package reconcile

import (
	"context"
	"log/slog"
	"sync"
	"time"

	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Contract declares the module to the composition root. Unit signals,
// service changes and identity/secret changes trigger a pass.
var Contract = module.Contract{
	Module:     "reconcile",
	Owns:       []string{"DriftRepo"},
	Requires:   []module.Name{"service.catalog", "reconcile.observer", "notify.notifier"},
	Provides:   []module.Name{"reconcile.drift"},
	Emits:      []string{"reconcile"},
	Subscribes: []string{"unit", "service", "user", "group", "secret"},
}

// ObserverContract declares the observation component: it compares
// records with the live state through the ports only, so the service
// module can show drift without depending on this module.
var ObserverContract = module.Contract{
	Module:   "reconcile.observer",
	Provides: []module.Name{"reconcile.observer"},
}

// Repo is what the module persists: the drift of the last pass.
type Repo = port.DriftRepo

// Services is what reconcile reads from the service module.
type Services interface {
	// Records lists every service record with its approval kinds.
	Records(ctx context.Context) ([]svc.Record, map[string][]string, error)
	// Resource loads the policy facts of one service.
	Resource(ctx context.Context, name string) (access.Resource, error)
	// Facts loads the facts of one service (nil when absent).
	Facts(ctx context.Context, name string) (*svc.Facts, error)
}

// Correction is an automatic correction a pass wants: the composition
// root issues it through the dispatcher (policy + audit) as the internal
// reconciler subject.
type Correction struct {
	Service string
	Actions []string
}

// Module is the reconcile use-case module.
type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Journal  journal.Scope[Repo]
	Backends port.Backends
	Services Services
	Observer *Observer
	Log      *slog.Logger
	// PlanTTL is how long an admin's plan can be applied (default 15m).
	PlanTTL time.Duration

	mu         sync.Mutex
	plans      map[string]storedPlan
	hist       map[string][]time.Time // service → recent auto corrections
	suppressed map[string]bool

	once    sync.Once
	trigger chan struct{}
}

// Ops is the module's operation table. An unfinished correction is
// rolled back (its undo restores the unit state observed before); the
// next pass re-plans.
func (m *Module) Ops() []module.OpDef {
	one := func(ctx context.Context, _ access.Subject, params any) (access.Resource, error) {
		return m.Services.Resource(ctx, params.(*api.ReconcileCorrectParams).Name)
	}
	return []module.OpDef{
		{Op: api.OpReconcilePlan, Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: m.plan},
		{Op: api.OpReconcileStatus, Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: m.status},
		{Op: api.OpReconcileApply, Class: access.ServiceOp, Effect: module.Journaled, Confirm: module.ConfirmClick, Resource: m.planResource, Handler: m.apply},
		{Op: api.OpReconcileCorrect, Class: access.InternalOnly, Effect: module.Journaled, Confirm: module.ConfirmInternal, Resource: one, Handler: m.correctOp},
	}
}

// On asks for a pass (see Contract.Subscribes).
func (m *Module) On(context.Context, event.Event) { m.Trigger() }

// planResource loads the facts of every service a stored plan covers;
// policy must permit each of them.
func (m *Module) planResource(ctx context.Context, _ access.Subject, params any) (access.Resource, error) {
	id := params.(*api.ReconcileApplyParams).PlanID
	r := access.Resource{Kind: access.Service, Name: "plan " + id}
	m.mu.Lock()
	sp, ok := m.plans[id]
	m.mu.Unlock()
	if !ok {
		return r, nil
	}
	for _, name := range sp.scope {
		f, err := m.Services.Facts(ctx, name)
		if err != nil {
			return r, err
		}
		if f != nil {
			r.Services = append(r.Services, *f)
		}
	}
	return r, nil
}

func (m *Module) publish(ctx context.Context, kind event.Kind, subject, data string) {
	if m.Env.Events != nil {
		m.Env.Events.Publish(ctx, kind, subject, data)
	}
}

func (m *Module) logErr(msg string, args ...any) {
	if m.Log != nil {
		m.Log.Error(msg, args...)
	}
}
