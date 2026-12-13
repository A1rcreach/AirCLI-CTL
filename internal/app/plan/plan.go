// Package plan runs the CTL service's plans: an ordered list of machine
// intents under an idempotency key, executed as one journaled operation
// — every step or none. Each intent family is a machine module (an
// Executor); the plan module only orders them, keys them and rolls them
// back together (docs/architecture/daemon-spi.md §7).
package plan

import (
	"context"
	"encoding/json"
	"maps"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{Module: "plan", Emits: []string{"plan", "gateway"}, Requires: []module.Name{"owned.ledger", "audit.chain", "notify.notifier"}}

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

// Finality is implemented by an Executor with irreversible intents (a
// deleted account cannot be brought back). A plan holds an irreversible
// step alone; at recovery Done tells whether it already took effect, and
// then the plan commits instead of rolling back.
type Finality interface {
	Irreversible(i api.Intent) bool
	Done(ctx context.Context, s api.Step) (bool, error)
}

// Deferred is implemented by an Executor with an intent that acts after
// the reply: the receipt-first restart of a unit that carries the reply
// (module.SelfRestart), the gateway's uninstall. Its plan holds it alone;
// the operation commits as the receipt and the returned function runs
// once the reply is out, its outcome an event (Outcomes) whose data is the
// receipt's operation id.
type Deferred interface {
	After(s api.Step, opID string) (func(ctx context.Context), bool)
	// Outcomes are the event kinds that report the step's outcome.
	Outcomes(s api.Step) []string
	// Interrupted reports the outcome of work a crash stopped after its
	// receipt; work is the state of the plan it ran as (WorkKey; "" when
	// it never started, otherwise decided by recovery).
	Interrupted(ctx context.Context, s api.Step, opID, work string)
}

// WorkKey is the idempotency key of the plan the work of receipt opID
// runs as (Execute), if it is one.
func WorkKey(opID string) string { return "receipt-work:" + opID }

func deferred(e Executor, s api.Step, opID string) (func(ctx context.Context), bool) {
	if d, ok := e.(Deferred); ok {
		return d.After(s, opID)
	}
	return nil, false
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

func (m *Module) executors() map[api.Intent]Executor {
	by := map[api.Intent]Executor{}
	for _, e := range m.Executors {
		for _, i := range e.Intents() {
			if _, dup := by[i]; dup {
				panic("plan: intent with two executors: " + string(i))
			}
			by[i] = e
		}
	}
	return by
}

// Intents are the machine intents plan.apply executes, sorted.
func (m *Module) Intents() []api.Intent {
	out := slices.Collect(maps.Keys(m.executors()))
	slices.Sort(out)
	return out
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
	return f, ok && f.Irreversible(s.Intent)
}

// Ops is the module's operation table. A crashed plan rolls back whole
// (recovery replays the undo steps), unless it is an irreversible step
// that already took effect: then it commits. Only
// local root and the CTL service itself send plans (link-only); the
// confirmation was asked upstream, on the business operation.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpPlanApply, Class: access.LinkOnly, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.apply,
			Recover: journal.Recoverer{Verify: m.verify}},
	}
}

// Status is the reply to a plan (and plan.query's answer) for op.
func Status(op port.Operation) api.PlanStatus {
	return api.PlanStatus{Key: op.Key, OpID: op.ID, State: op.State, Error: op.Error}
}

func (m *Module) apply(c *module.Call) (any, error) {
	p := c.Params.(*api.Plan)
	by, err := m.check(p)
	if err != nil {
		return nil, err
	}
	op, prior, err := m.Journal.BeginKeyed(c.Ctx, p.Key, string(api.OpPlanApply), p.Subject, c.Subject.UID, p.Redacted(), nil)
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
	s := p.Steps[0]
	work, isDeferred := deferred(by[s.Intent], s, op.ID())
	var follow *journal.Op
	if isDeferred {
		if follow, err = module.Promise(c.Ctx, m.Journal, op, Owner, p.Subject, c.Subject.UID, s); err != nil {
			return nil, op.Abort(c.Ctx, err)
		}
	}
	steps, err := m.run(c.Ctx, op, by, p)
	if err != nil {
		if follow != nil {
			_ = follow.Abort(c.Ctx, err)
		}
		return nil, err
	}
	st := Status(op.Record())
	st.Steps = steps
	if isDeferred {
		return module.Receipt{Result: st, Then: module.Keep(follow, string(api.OpPlanApply), work)}, nil
	}
	return st, nil
}

// Owner names the plan module as the owner of the work its receipts
// promise (module.Promise).
const Owner = "plan"

// Promised settles the work deferred steps promised; the work is the step.
func (m *Module) Promised() module.Promised { return promised{m} }

type promised struct{ m *Module }

func (p promised) step(work json.RawMessage) (api.Step, Deferred, bool) {
	var s api.Step
	if json.Unmarshal(work, &s) != nil {
		return s, nil, false
	}
	d, ok := p.m.executors()[s.Intent].(Deferred)
	return s, d, ok
}

func (p promised) Outcomes(work json.RawMessage) []string {
	if s, d, ok := p.step(work); ok {
		return d.Outcomes(s)
	}
	return nil
}

func (p promised) Interrupted(ctx context.Context, work json.RawMessage, receipt string) {
	s, d, ok := p.step(work)
	if !ok {
		return
	}
	state := ""
	if w, err := p.m.Journal.ByKey(ctx, WorkKey(receipt)); err == nil {
		state = w.State
	}
	d.Interrupted(ctx, s, receipt, state)
}

// Execute runs an internal plan, the work a receipt promised (the
// gateway's uninstall): checked like a sent plan, journaled under its key
// (a crash rolls it back at recovery), rolled back whole on failure. A
// key already used means it ran (or rolled back) before: nothing to do.
func (m *Module) Execute(ctx context.Context, p api.Plan) error {
	by, err := m.check(&p)
	if err != nil {
		return err
	}
	op, prior, err := m.Journal.BeginKeyed(ctx, p.Key, string(api.OpPlanApply), p.Subject, 0, p.Redacted(), nil)
	if err != nil || prior != nil {
		return err
	}
	_, err = m.run(ctx, op, by, &p)
	return err
}

// check holds a plan to its floor: well formed, every step's intent
// known and its executor's check passed, an irreversible or deferred
// step alone.
func (m *Module) check(p *api.Plan) (map[api.Intent]Executor, error) {
	if err := p.Check(); err != nil {
		return nil, fault.New(fault.Invalid, "%v", err)
	}
	by := m.executors()
	for i, s := range p.Steps {
		e, ok := by[s.Intent]
		if !ok {
			return nil, fault.New(fault.Unsupported, "plan: step %d: intent %s has no machine module yet", i, s.Intent)
		}
		if err := e.Check(s); err != nil {
			return nil, fault.New(fault.Unsafe, "plan: step %d (%s %s): %v", i, s.Intent, s.Target, err)
		}
		if _, ok := irreversible(e, s); ok && len(p.Steps) != 1 {
			return nil, fault.New(fault.Unsafe, "plan: step %d (%s %s) cannot be undone; it must be the plan's only step", i, s.Intent, s.Target)
		}
		if _, ok := deferred(e, s, ""); ok && len(p.Steps) != 1 {
			return nil, fault.New(fault.Unsafe, "plan: step %d (%s %s) acts after the reply; it must be the plan's only step", i, s.Intent, s.Target)
		}
	}
	return by, nil
}

// run performs the steps of p under op and commits it; a failure rolls
// the whole plan back.
func (m *Module) run(ctx context.Context, op *journal.Op, by map[api.Intent]Executor, p *api.Plan) ([]api.StepResult, error) {
	fail := func(err error) ([]api.StepResult, error) { return nil, op.Abort(ctx, err) }
	if err := op.Prepared(ctx); err != nil {
		return fail(err)
	}
	var wrote []machine.Owned
	var steps []api.StepResult
	for _, s := range p.Steps {
		objs, err := by[s.Intent].Run(ctx, op, s)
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
	if err := json.Unmarshal([]byte(op.Plan), &p); err != nil || len(p.Steps) != 1 {
		return false, journal.Change{}, nil
	}
	e, ok := m.executors()[p.Steps[0].Intent]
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
