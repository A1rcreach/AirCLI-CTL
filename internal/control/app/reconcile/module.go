// Package reconcile is the control service's desired-vs-actual use case: it
// compares the service records (Services) with the machine facts the
// host agent reports (state.service), keeps the drift of the last pass in
// ctl.db (reconcile_drift), announces only changed drift, offers admin
// plans bound to the observed state (reconcile.plan / reconcile.apply)
// and issues the corrections the auto policy permits as plans of unit
// intents (plan.apply). Passes are driven by daemon events (unit state,
// owned drift, service changes; see Handlers) and a low-frequency
// fallback pass (Run, every reconcile.fallback_seconds).
package reconcile

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Repo is what the module persists: the drift of the last pass.
type Repo = port.DriftRepo

// Service is one service record as reconcile sees it, with its policy
// facts (reconcile.apply is a service operation on every planned service).
type Service struct {
	Record dr.Record
	Facts  policy.Facts
}

// Services reads the service records. The first implementation asks the
// host agent (service.list/service.show over the link); it moves to ctl.db
// with the service module.
type Services interface {
	Services(ctx context.Context) ([]Service, error)
}

// Machine reads the machine facts of services (the host agent's state.service).
type Machine interface {
	StateService(ctx context.Context, names []string) (api.StateServiceResult, error)
}

// Plans sends a request's plan (control/app/machine.Planner).
type Plans interface {
	Apply(c *module.Call, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error)
}

// SettingReader reads a setting's effective value (control/app/setting).
type SettingReader interface {
	Int(ctx context.Context, key setting.Key) (int64, error)
}

// Notifier stores notification drafts (control/app/notify).
type Notifier interface {
	Notify(ctx context.Context, d dn.Draft, eventKey string) error
}

// Events publishes business events (control/app/events).
type Events interface {
	Publish(ctx context.Context, kind, subject, data string)
}

// Module is the reconcile module of the control plane.
type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Services Services
	Machine  Machine
	Planner  Plans
	Requests module.Requests
	Notifier Notifier
	Events   Events
	Values   SettingReader
	Log      *slog.Logger
	// PlanTTL is how long an admin's plan can be applied (default 15m).
	PlanTTL time.Duration

	mu         sync.Mutex
	pass       sync.Mutex
	plans      map[string]storedPlan
	hist       map[string][]time.Time // service → recent auto corrections
	suppressed map[string]bool

	once    sync.Once
	trigger chan struct{}
}

// Name is the module name.
func (m *Module) Name() string { return "reconcile" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpReconcilePlan, Class: policy.RoleRead, Effect: module.Read, Resource: module.NoResource, Handler: m.plan},
		{Op: api.OpReconcileStatus, Class: policy.RoleRead, Effect: module.Read, Resource: module.NoResource, Handler: m.status},
		{Op: api.OpReconcileApply, Class: policy.ServiceOp, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: m.planResource, Handler: m.apply},
		{Op: api.OpReconcileCorrect, Class: policy.Internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: correctResource, Handler: m.autoCorrect},
	}
}

// planResource loads the facts of every service a stored plan covers;
// policy must permit each of them.
func (m *Module) planResource(ctx context.Context, _ module.Caller, params any) (policy.Resource, error) {
	id := params.(*api.ReconcileApplyParams).PlanID
	r := policy.Resource{Kind: policy.Service, Name: "plan " + id}
	m.mu.Lock()
	sp, ok := m.plans[id]
	m.mu.Unlock()
	if !ok {
		return r, nil
	}
	all, err := m.Services.Services(ctx)
	if err != nil {
		return r, err
	}
	in := map[string]bool{}
	for _, n := range sp.scope {
		in[n] = true
	}
	for _, s := range all {
		if in[s.Record.Name] {
			r.Services = append(r.Services, s.Facts)
		}
	}
	return r, nil
}

func (m *Module) publish(ctx context.Context, kind, subject, data string) {
	if m.Events != nil {
		m.Events.Publish(ctx, kind, subject, data)
	}
}

func (m *Module) logErr(msg string, args ...any) {
	if m.Log != nil {
		m.Log.Error(msg, args...)
	}
}

// correctResource names the service an automatic correction is about (the
// audit's reason names it; the principal's rule needs no facts).
func correctResource(_ context.Context, _ module.Caller, params any) (policy.Resource, error) {
	return policy.Resource{Kind: policy.Service, Name: params.(*api.ReconcileCorrectParams).Service}, nil
}
