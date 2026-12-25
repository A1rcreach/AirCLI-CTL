// Package plan runs the control service's plans: an ordered list of machine
// intents under an idempotency key, executed as one journaled operation
// — every step or none. Each intent family is a machine module (an
// Executor); the plan module only orders them, keys them and rolls them
// back together (docs/architecture/daemon-spi.md §7).
package plan

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/registry"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{Module: "plan", Emits: []string{"plan"}, Requires: []module.Name{"owned.ledger", "audit.chain", "layout.roots", "notify.notifier"}}

// Executor is a machine module: it performs the intents it names inside
// a plan's operation. Check validates a step before anything of the plan
// runs (the machine safety floor); Run records the undo of each side
// effect on op before making it, so a failed or crashed plan rolls back
// whole.
// Ledger turns what the steps wrote into the owned change committed with
// the operation (app/owned).
type Ledger interface {
	Record(objs ...machine.Owned) journal.Change
}

type Executor interface {
	Intents() []api.Intent
	Check(s api.Step) error
	// Run performs one step and returns the owned objects it wrote or
	// removed; they are committed with the operation.
	Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error)
	RegisterCompensators(j *journal.Journal)
}

// Finality is implemented by an Executor with irreversible steps (a
// deleted account cannot be brought back; a final extension). A plan
// holds an irreversible step alone; at recovery Done tells whether it
// already took effect, and then the plan commits instead of rolling
// back.
type Finality interface {
	Irreversible(s api.Step) bool
	Done(ctx context.Context, s api.Step) (bool, error)
}

// Module is the plan executor.
type Module struct {
	Env       module.Env
	Journal   journal.Scope[struct{}]
	Executors []Executor
	Owned     Ledger
	// Audit finds the audit record of the request that ran a plan (a
	// repeated key reports the first request's exec_seq).
	Audit PlanAudit
}

// PlanAudit finds the seq of the audit record of a plan's request.
type PlanAudit interface {
	PlanSeq(ctx context.Context, opID string) (int64, error)
}

func (m *Module) executors() *registry.Registry[api.Intent, Executor] {
	var entries []registry.Entry[api.Intent, Executor]
	for _, e := range m.Executors {
		for _, i := range e.Intents() {
			entries = append(entries, registry.Entry[api.Intent, Executor]{Key: i, Value: e})
		}
	}
	return registry.MustNew(entries...)
}

// Intents are the machine intents plan.apply executes, sorted.
func (m *Module) Intents() []api.Intent {
	return registry.SortedKeys(m.executors())
}

// RegisterCompensators registers every machine module's undo kinds.
func (m *Module) RegisterCompensators(j *journal.Journal) {
	for _, e := range m.Executors {
		e.RegisterCompensators(j)
	}
}

// irreversible returns the executor's finality when s cannot be undone.
func irreversible(e Executor, s api.Step) (Finality, bool) {
	f, ok := e.(Finality)
	return f, ok && f.Irreversible(s)
}

// Ops is the module's operation table. A crashed plan rolls back whole
// (recovery replays the undo steps), unless it is an irreversible step
// that already took effect: then it commits. Only
// local root and the control service itself send plans (internal); the
// confirmation was asked upstream, on the business operation.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		module.HostWriteOp(api.OpPlanApply, access.OpMeta{Mode: access.ModeInternal}, journal.Recoverer{Verify: m.verify}, module.SystemResource, m.apply),
	}
}

// Status is the reply to a plan (and plan.query's answer) for op.
func Status(op port.Operation) api.PlanStatus {
	return api.PlanStatus{Key: op.Key, OpID: op.ID, State: op.State, Error: op.Error}
}

func (m *Module) apply(c *module.Call, hw *module.HostWriteCap) (any, error) {
	p := c.Params.(*api.Plan)
	by, err := m.check(p)
	if err != nil {
		return nil, err
	}
	safePlan, err := api.RedactParams(api.OpPlanApply, p)
	if err != nil {
		return nil, fault.User(fault.Internal, "err.detail.plan.redaction_projection_unavailable", nil, "plan redaction projection unavailable")
	}
	op, prior, err := hw.BeginKeyed(c.Ctx, p.Key, p.Subject, safePlan)
	if err != nil {
		return nil, err
	}
	if prior != nil {
		st := Status(*prior)
		if st.ExecSeq, err = m.Audit.PlanSeq(c.Ctx, prior.ID); err != nil {
			return nil, err
		}
		return st, nil
	}
	c.OpID = op.ID()
	steps, err := m.run(c.Ctx, op, by, p)
	if err != nil {
		return nil, err
	}
	st := Status(op.Record())
	st.Steps = steps
	return st, nil
}

// check holds a plan to its floor: well formed, every step's intent
// known and its executor's check passed, an irreversible step alone.
func (m *Module) check(p *api.Plan) (*registry.Registry[api.Intent, Executor], error) {
	if err := p.Check(); err != nil {
		return nil, err
	}
	by := m.executors()
	for i, s := range p.Steps {
		e, ok := by.Get(s.Intent)
		if !ok {
			return nil, fault.User(fault.Unsupported, "err.detail.plan.plan_step_intent_machine_module_yet", map[string]string{"step": fmt.Sprint(i), "intent": fmt.Sprint(s.Intent)}, "plan: step %d: intent %s has no machine module yet", i, s.Intent)
		}
		if err := e.Check(s); err != nil {
			if _, _, ok := fault.UserText(err); ok {
				return nil, err
			}
			return nil, fault.User(fault.SafetyCheck, "err.detail.plan.step", map[string]string{"step": fmt.Sprint(i), "value": fmt.Sprint(s.Intent), "other": fmt.Sprint(s.Target)}, "plan: step %d (%s %s): %v", i, s.Intent, s.Target, err)
		}
		if _, ok := irreversible(e, s); ok && len(p.Steps) != 1 {
			return nil, fault.User(fault.SafetyCheck, "err.detail.plan.plan_step_undone_plan_s_step", map[string]string{"step": fmt.Sprint(i), "value": fmt.Sprint(s.Intent), "other": fmt.Sprint(s.Target)}, "plan: step %d (%s %s) cannot be undone; it must be the plan's only step", i, s.Intent, s.Target)
		}
	}
	return by, nil
}

// run performs the steps of p under op and commits it; a failure rolls
// the whole plan back.
func (m *Module) run(ctx context.Context, op *journal.Op, by *registry.Registry[api.Intent, Executor], p *api.Plan) ([]api.StepResult, error) {
	fail := func(err error) ([]api.StepResult, error) { return nil, op.Abort(ctx, err) }
	if err := op.Prepared(ctx); err != nil {
		return fail(err)
	}
	var wrote []machine.Owned
	var steps []api.StepResult
	for _, s := range p.Steps {
		exec, _ := by.Get(s.Intent)
		objs, err := exec.Run(ctx, op, s)
		if err != nil {
			return fail(err)
		}
		wrote = append(wrote, objs...)
		r := api.StepResult{Intent: s.Intent, Target: s.Target}
		for _, o := range objs {
			r.Objects = append(r.Objects, o.Path)
		}
		steps = append(steps, r)
	}
	if err := op.Applied(ctx); err != nil {
		return fail(err)
	}
	if err := op.Commit(ctx, m.Owned.Record(wrote...)); err != nil {
		return fail(err)
	}
	if m.Env.Events != nil {
		m.Env.Events.Publish(ctx, api.EventPlanApplied, p.Subject, p.Key)
	}
	return steps, nil
}

// verify commits a crashed plan whose one irreversible step already took
// effect; every other plan rolls back.
func (m *Module) verify(ctx context.Context, op port.Operation) (bool, journal.Change, error) {
	var p api.Plan
	if err := jsonstrict.Decode([]byte(op.Plan), &p); err != nil {
		return false, journal.Change{}, err
	}
	if len(p.Steps) != 1 {
		return false, journal.Change{}, nil
	}
	e, ok := m.executors().Get(p.Steps[0].Intent)
	if !ok {
		return false, journal.Change{}, nil
	}
	f, ok := irreversible(e, p.Steps[0])
	if !ok {
		return false, journal.Change{}, nil
	}
	done, err := f.Done(ctx, p.Steps[0])
	return done, journal.Change{}, err
}
