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
	dr "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/reconcile"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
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
	// ServiceFacts batch-loads authoritative service facts in a single read
	// transaction for plan/status/apply scope loading.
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
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpReconcilePlan, Meta: auth, Effect: module.Read, Resource: module.TypedResourceLoader(m.planScopeResource), ListFilter: m.planItems()}, m.plan),
		module.Typed(module.OpDef{Op: api.OpReconcileStatus, Meta: auth, Effect: module.Read, Resource: module.TypedResourceLoader(m.statusScopeResource), ListFilter: m.statusItems()}, m.status),
		module.Typed(module.OpDef{Op: api.OpReconcileApply, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: module.TypedResourceLoader(m.planResource)}, m.apply),
		module.Typed(module.OpDef{Op: api.OpReconcileCorrect, Meta: api.OpMeta{Mode: api.ModeInternal}, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: module.TypedResourceLoader(correctResource)}, m.autoCorrect),
	}
}

func (m *Module) planItems() *module.ListFilter {
	return module.FieldItems(
		api.OpServiceShow,
		module.Service,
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
	)
}

func (m *Module) statusItems() *module.ListFilter {
	return module.FieldItems(
		api.OpServiceShow,
		module.Service,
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
	)
}

// planScopeResource loads the service facts covered by a reconcile.plan
// request so the outer Decide and follow-up show/apply checks share one
// load. It never returns NotFound or Conflict before authorization: missing
// or hidden named services are mapped to an indistinguishable NotFound by
// Hub follow-up authorization after the outer collection gate passes.
func (m *Module) planScopeResource(ctx context.Context, _ module.Caller, p *api.ReconcilePlanParams) (module.Resource, error) {
	r := module.KindResource(module.Service)
	r.SetStates()
	if p != nil && len(p.Services) > 0 {
		for _, n := range p.Services {
			if err := validate.ServiceName(n); err != nil {
				return r, err
			}
		}
		attrs, err := m.scopeServiceAttrs(ctx, p.Services)
		if err != nil {
			return r, err
		}
		r.SetStates(attrs...)
		return r, nil
	}
	all, err := m.Services.Services(ctx)
	if err != nil {
		return r, err
	}
	var names []string
	var sel []Service
	for _, s := range all {
		if reconciled(s.Record) {
			names = append(names, s.Record.Name)
			sel = append(sel, s)
		}
	}
	if len(names) == 0 {
		return r, nil
	}
	if m.ServiceFacts != nil {
		attrs, err := m.scopeServiceAttrs(ctx, names)
		if err != nil {
			return r, err
		}
		r.SetStates(attrs...)
		return r, nil
	}
	attrs, err := attrsFromServices(sel)
	if err != nil {
		return r, err
	}
	r.SetStates(attrs...)
	return r, nil
}

// statusScopeResource loads the service facts covered by a reconcile.status
// request. It never reads drift or returns NotFound for named services
// before authorization (zero existence oracle).
func (m *Module) statusScopeResource(ctx context.Context, _ module.Caller, p *api.ReconcilePlanParams) (module.Resource, error) {
	r := module.KindResource(module.Service)
	r.SetStates()
	var names []string
	if p != nil && len(p.Services) > 0 {
		for _, n := range p.Services {
			if err := validate.ServiceName(n); err != nil {
				return r, err
			}
		}
		names = p.Services
	} else {
		err := m.Store.Read(ctx, func(tx Repo) error {
			all, err := tx.ListDrift()
			if err != nil {
				return err
			}
			for _, st := range all {
				names = append(names, st.Service)
			}
			return nil
		})
		if err != nil {
			return r, err
		}
	}
	if len(names) == 0 {
		return r, nil
	}
	attrs, err := m.scopeServiceAttrs(ctx, names)
	if err != nil {
		return r, err
	}
	r.SetStates(attrs...)
	return r, nil
}

// scopeServiceAttrs loads classified service facts for names, omitting
// missing records (fail-closed) and rejecting facts that lack a name.
func (m *Module) scopeServiceAttrs(ctx context.Context, names []string) ([]map[string]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	if m.ServiceFacts != nil {
		facts, err := m.ServiceFacts(ctx, names)
		if err != nil {
			return nil, err
		}
		out := make([]map[string]string, 0, len(facts))
		for _, f := range facts {
			for _, attrs := range f.Resource.StateAttrs() {
				if attrs["name"] == "" {
					return nil, fault.User(fault.Internal, "err.detail.internal", nil, "service scope fact missing name")
				}
				out = append(out, attrs)
			}
		}
		return out, nil
	}
	all, err := m.Services.Services(ctx)
	if err != nil {
		return nil, err
	}
	in := make(map[string]bool, len(names))
	for _, n := range names {
		in[n] = true
	}
	var sel []Service
	seen := make(map[string]bool, len(names))
	for _, s := range all {
		if in[s.Record.Name] && !seen[s.Record.Name] {
			seen[s.Record.Name] = true
			sel = append(sel, s)
		}
	}
	return attrsFromServices(sel)
}

func attrsFromServices(sel []Service) ([]map[string]string, error) {
	out := make([]map[string]string, 0, len(sel))
	for _, s := range sel {
		attrs := serviceFactAttrs(s.Facts)
		if attrs["name"] == "" {
			return nil, fault.User(fault.Internal, "err.detail.internal", nil, "service scope fact missing name")
		}
		out = append(out, attrs)
	}
	return out, nil
}

// planResource loads the facts of every service a stored plan covers into
// AttrSets for a single Decide: every service must be allowed and none may
// match a deny rule. (If a service in sp.scope was deleted after plan, m.apply
// rejects the mismatch when re-taking the snapshot/digest.)
func (m *Module) planResource(ctx context.Context, _ module.Caller, p *api.ReconcileApplyParams) (module.Resource, error) {
	id := p.PlanID
	r := module.NamedResource(module.Service, "plan "+id)
	r.SetStates()
	m.mu.Lock()
	sp, ok := m.plans[id]
	m.mu.Unlock()
	if !ok {
		return r, nil
	}
	attrs, err := m.scopeServiceAttrs(ctx, sp.scope)
	if err != nil {
		return r, err
	}
	r.SetStates(attrs...)
	return r, nil
}

func serviceFactAttrs(f svc.Facts) map[string]string {
	plain := "false"
	if f.Plain {
		plain = "true"
	}
	return map[string]string{
		"kind":      module.Service,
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
func correctResource(_ context.Context, _ module.Caller, p *api.ReconcileCorrectParams) (module.Resource, error) {
	return module.NamedResource(module.Service, p.Service), nil
}
