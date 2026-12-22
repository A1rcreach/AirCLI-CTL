// Package reconcile is the control service's desired-vs-actual use case: it
// compares the service records (Services) with the machine facts the
// host agent reports (state.service), keeps the drift of the last pass in
// ctl.db (reconcile_drift), announces only changed drift, offers authorized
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
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/reconcile"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Repo is what the module persists: the drift of the last pass.
type Repo = port.DriftRepo

// Service is one service record as reconcile sees it, with its classification
// facts (reconcile.apply evaluates policy against every planned service).
type Service struct {
	Record dr.Record
	Facts  svc.Facts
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
type Notifier = module.Notifier

// Events publishes business events (control/app/events).
type Events = module.EventPublisher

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
	// CanApply reports whether caller is authorized to run reconcile.apply
	// for the proposed plan resource (full AttrSets including name).
	CanApply func(ctx context.Context, caller module.Caller, res policy.Resource) bool
	// CanShow reports whether caller is authorized to view a named service
	// (prevents existence oracles on named reconcile.plan / reconcile.status).
	CanShow func(ctx context.Context, caller module.Caller, res policy.Resource) bool
	// ServiceFacts batch-loads authoritative service facts in a single read
	// transaction for O(1) list filtering and named-service gating.
	ServiceFacts func(ctx context.Context, names []string) ([]module.ItemFact, error)
	// PlanTTL is how long an executable plan can be applied (default 15m).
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
	auth := policy.OpMeta{Mode: policy.ModeAuthorized}
	return []module.OpDef{
		{Op: api.OpReconcilePlan, Meta: auth, Effect: module.Read, Resource: module.NoResource, Handler: m.plan, Items: m.planItems()},
		{Op: api.OpReconcileStatus, Meta: auth, Effect: module.Read, Resource: module.NoResource, Handler: m.status, Items: m.statusItems()},
		{Op: api.OpReconcileApply, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: m.planResource, Handler: m.apply},
		{Op: api.OpReconcileCorrect, Meta: policy.OpMeta{Mode: policy.ModeInternal}, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: correctResource, Handler: m.autoCorrect},
	}
}

func (m *Module) planItems() *module.ListItems {
	return module.FieldItemsWithFacts(
		api.OpServiceShow,
		policy.Service,
		func(r api.PlanResult) []api.ServicePlan { return r.Services },
		func(r api.PlanResult, kept []api.ServicePlan) api.PlanResult {
			if len(kept) < len(r.Services) {
				// Never leak hidden services' plan digest or executable count.
				r.Digest = ""
				r.ID = ""
				r.ExpiresAt = 0
			}
			r.Services = kept
			r.Drifted = 0
			r.Executable = 0
			for _, s := range kept {
				if len(s.Drift) > 0 {
					r.Drifted++
				}
				for _, d := range s.Drift {
					if d.Permit != dr.PermitReport {
						r.Executable++
					}
				}
			}
			return r
		},
		func(s api.ServicePlan) string { return s.Name },
		func(ctx context.Context, items []api.ServicePlan) ([]module.ItemFact, error) {
			if len(items) == 0 || m.ServiceFacts == nil {
				return nil, nil
			}
			names := make([]string, 0, len(items))
			for _, s := range items {
				names = append(names, s.Name)
			}
			return m.ServiceFacts(ctx, names)
		},
	)
}

func (m *Module) statusItems() *module.ListItems {
	return module.FieldItemsWithFacts(
		api.OpServiceShow,
		policy.Service,
		func(r api.ReconcileStatusResult) []api.DriftStatus { return r.Services },
		func(r api.ReconcileStatusResult, kept []api.DriftStatus) api.ReconcileStatusResult {
			r.Services = kept
			r.Drifted = 0
			for _, s := range kept {
				if len(s.Drift) > 0 {
					r.Drifted++
				}
			}
			return r
		},
		func(s api.DriftStatus) string { return s.Name },
		func(ctx context.Context, items []api.DriftStatus) ([]module.ItemFact, error) {
			if len(items) == 0 || m.ServiceFacts == nil {
				return nil, nil
			}
			names := make([]string, 0, len(items))
			for _, s := range items {
				names = append(names, s.Name)
			}
			return m.ServiceFacts(ctx, names)
		},
	)
}

// planResource loads the facts of every service a stored plan covers into
// AttrSets for a single Decide: every service must be allowed and none may
// match a deny rule. (If a service in sp.scope was deleted after plan, m.apply
// rejects the mismatch when re-taking the snapshot/digest.)
func (m *Module) planResource(ctx context.Context, _ module.Caller, params any) (policy.Resource, error) {
	id := params.(*api.ReconcileApplyParams).PlanID
	r := policy.Resource{Kind: policy.Service, Name: "plan " + id}
	m.mu.Lock()
	sp, ok := m.plans[id]
	m.mu.Unlock()
	if !ok {
		return r, nil
	}
	if m.ServiceFacts != nil {
		facts, err := m.ServiceFacts(ctx, sp.scope)
		if err != nil {
			return r, err
		}
		for _, f := range facts {
			r.AttrSets = append(r.AttrSets, f.Resource.AttrSets...)
		}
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
			r.AttrSets = append(r.AttrSets, serviceFactAttrs(s.Facts))
		}
	}
	return r, nil
}

func serviceFactAttrs(f svc.Facts) map[string]string {
	plain := "false"
	if f.Plain {
		plain = "true"
	}
	return map[string]string{
		"kind":      policy.Service,
		"name":      f.Name,
		"home":      f.Home,
		"runtime":   f.Runtime,
		"plain":     plain,
		"origin":    f.Origin,
		"run_user":  f.RunUser,
		"run_group": f.RunGroup,
		"hardening": f.Hardening,
	}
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
