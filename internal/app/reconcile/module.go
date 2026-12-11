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

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Module is the reconcile use-case module.
type Module struct {
	Env        module.Env
	Store      port.Store
	Journal    *journal.Journal
	Backends   port.Backends
	Accounts   port.Accounts
	Procs      port.Processes
	Containers port.Containers
	Log        *slog.Logger
	// PlanTTL is how long an admin's plan can be applied (default 15m).
	PlanTTL time.Duration
	// Correct asks for an automatic correction through the single policy
	// entry (wired by app/core to a reconcile.correct request issued as
	// the internal reconciler subject).
	Correct func(ctx context.Context, name string, actions []string) error

	mu         sync.Mutex
	plans      map[string]storedPlan
	hist       map[string][]time.Time // service → recent auto corrections
	suppressed map[string]bool

	once    sync.Once
	trigger chan struct{}
}

// Defs returns the module's operations.
func (m *Module) Defs() []module.OpDef {
	one := func(_ context.Context, tx port.Tx, _ access.Subject, params any) (access.Resource, error) {
		return module.ServiceResource(tx, params.(*api.ReconcileCorrectParams).Name, m.Env.Ops())
	}
	return []module.OpDef{
		{Op: api.OpServiceSetDesired, Resource: m.desiredResource, Handler: m.setDesired},
		{Op: api.OpReconcilePlan, Resource: module.NoResource, Handler: m.plan},
		{Op: api.OpReconcileStatus, Resource: module.NoResource, Handler: m.status},
		{Op: api.OpReconcileApply, Resource: m.planResource, Handler: m.apply},
		{Op: api.OpReconcileCorrect, Resource: one, Handler: m.correctOp},
	}
}

// planResource loads the facts of every service a stored plan covers;
// policy must permit each of them.
func (m *Module) planResource(_ context.Context, tx port.Tx, _ access.Subject, params any) (access.Resource, error) {
	id := params.(*api.ReconcileApplyParams).PlanID
	r := access.Resource{Kind: access.Service, Name: "plan " + id}
	m.mu.Lock()
	sp, ok := m.plans[id]
	m.mu.Unlock()
	if !ok {
		return r, nil
	}
	for _, name := range sp.scope {
		f, err := module.ServiceFacts(tx, name, m.Env.Ops())
		if err != nil {
			return r, err
		}
		if f != nil {
			r.Services = append(r.Services, *f)
		}
	}
	return r, nil
}

// Recoverers: an unfinished desired-state change is rolled back (it only
// touches the database); an unfinished correction is rolled back (its undo restores
// the unit state observed before); the next pass re-plans.
func (m *Module) Recoverers() map[string]journal.Recoverer {
	return map[string]journal.Recoverer{string(api.OpServiceSetDesired): {}, string(api.OpReconcileApply): {}, string(api.OpReconcileCorrect): {}}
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
