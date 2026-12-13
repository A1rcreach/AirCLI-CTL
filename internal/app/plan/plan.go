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

// AfterType is the journal type of the work a receipt promised: opened
// with the receipt's operation (key "after:<receipt id>"), closed once
// the work reported its outcome. One a crash left open is settled at
// recovery: unless its outcome was already reported, the executor reports
// it (Interrupted), exactly once however often the daemon starts.
const AfterType = "plan.after"

// AfterReceipt is the crash point after a receipt is out and before the
// work it promised runs (crash-test binaries only).
const AfterReceipt = "deferred"

// WorkKey is the idempotency key of the plan the work of receipt opID
// runs as (Execute), if it is one.
func WorkKey(opID string) string { return "receipt-work:" + opID }

// after is the plan of an AfterType operation.
type after struct {
	Receipt string   `json:"receipt"`
	Step    api.Step `json:"step"`
}

func deferred(e Executor, s api.Step, opID string) (func(ctx context.Context), bool) {
	if d, ok := e.(Deferred); ok {
		return d.After(s, opID)
	}
	return nil, false
}

// Module is the plan executor.
type Module struct {
	Env module.Env
	// Log reads the recorded events (settle looks for outcomes).
	Log interface {
		Since(ctx context.Context, seq int64, limit int) ([]port.Event, error)
	}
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
		{Op: api.OpPlanApply, Class: access.LinkOnly, Effect: module.Journaled, Confirm: module.ConfirmUpstream, Resource: module.SystemResource, Handler: m.apply,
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
		if follow, err = m.Journal.Begin(c.Ctx, AfterType, p.Subject, c.Subject.UID, after{Receipt: op.ID(), Step: s}, nil); err != nil {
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
		return module.Receipt{Result: st, Then: func(ctx context.Context) {
			journal.Crashpoint(string(api.OpPlanApply), AfterReceipt)
			work(ctx)
			// the outcome is reported; a failed commit leaves the work to
			// recovery, which finds the report and only closes it
			_ = follow.Commit(ctx)
		}}, nil
	}
	return st, nil
}

// AfterRecoverer settles the work receipts promised (AfterType).
func (m *Module) AfterRecoverer() journal.Recoverer { return journal.Recoverer{Settle: m.settle} }

// settle reports work a crash stopped after its receipt: nothing when the
// receipt never committed (no reply promised anything) or the outcome was
// reported before the crash.
func (m *Module) settle(ctx context.Context, op port.Operation) {
	var a after
	if err := json.Unmarshal([]byte(op.Plan), &a); err != nil {
		return
	}
	receipt, err := m.Journal.Get(ctx, a.Receipt)
	if err != nil || receipt.State != journal.Committed {
		return
	}
	d, ok := m.executors()[a.Step.Intent].(Deferred)
	if !ok || m.reported(ctx, a.Receipt, d.Outcomes(a.Step)) {
		return
	}
	work := ""
	if w, err := m.Journal.ByKey(ctx, WorkKey(a.Receipt)); err == nil {
		work = w.State
	}
	d.Interrupted(ctx, a.Step, a.Receipt, work)
}

// reported tells whether an outcome event of receipt opID is recorded.
// Recovery runs before the daemon serves, so the CTL service has not yet
// fetched (and pruned) an event reported before the crash.
func (m *Module) reported(ctx context.Context, opID string, kinds []string) bool {
	var seq int64
	for {
		es, err := m.Log.Since(ctx, seq, 1000)
		if err != nil || len(es) == 0 {
			return false
		}
		for _, e := range es {
			if e.Data == opID && slices.Contains(kinds, e.Kind) {
				return true
			}
			seq = e.Seq
		}
	}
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
		m.Env.Events.Publish(ctx, api.EventPlanApply, p.Subject, p.Key)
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
