// Package machine is how the control plane changes the machine: a
// business operation renders its change into a plan of machine intents
// and the Planner sends it over the link under the idempotency key
// ctl:<request id>. The host agent runs the plan whole; the dispatcher then
// writes the request's audit result with the host agent's exec_log seq. A
// control service that stopped between its audit intent and that result
// settles the request after a restart through plan.query (Settle).
//
// A request that also changes business data writes that change as a
// pending row before its plan and applies it after (Planner.Change and
// the module's Finisher, control/app/module); Settle applies or drops a row a stopped
// service left, so business data and machine never disagree.
package machine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

// ErrNoFinisher reports a pending change whose kind has no registered Finisher.
var ErrNoFinisher = errors.New("no finisher registered")

// Link sends plans to the host agent and asks after them.
type Link interface {
	Apply(ctx context.Context, p api.Plan) (api.PlanStatus, error)
	Query(ctx context.Context, key string) (api.PlanStatus, error)
}

// Key is the idempotency key of the plan a request sends.
func Key(requestID string) string { return "ctl:" + requestID }

// Pendings is the store of pending changes.
type Pendings = port.UnitOfWork[port.PendingRepo]

// Planner sends a request's plan.
type Planner struct {
	Link    Link
	Pending Pendings
	Clock   clock.Clock
}

// Change sends the plan of a request that also changes business data:
// it records data (the change, in kind's own encoding) as pending, sends
// the plan (Apply) and, once the plan committed, has f apply the change
// (f commits it and deletes the pending row in one transaction). A plan
// rolled back drops the pending row; a service that stops after the plan
// leaves the row to Settle, which applies or drops it.
func (p *Planner) Change(c *module.Call, f module.Finisher, kind string, data []byte, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error) {
	if err := planned(c); err != nil {
		return api.PlanStatus{}, err
	}
	if err := p.Pending.Write(c.Ctx, func(tx port.PendingRepo) error {
		return tx.PutPending(p.Pend(c, kind, data))
	}); err != nil {
		return api.PlanStatus{}, err
	}
	return p.Recorded(c, f, kind, data, subject, revision, steps...)
}

// Begin makes c's request a plan request before the module writes its
// pending row itself (Pend, Recorded): that write is then not the
// request's own local transaction.
func (p *Planner) Begin(c *module.Call) error { return planned(c) }

// Pend is the pending row of request c's change (Begin, Recorded).
func (p *Planner) Pend(c *module.Call, kind string, data []byte) port.Pending {
	return port.Pending{RequestID: c.RequestID, Kind: kind, Data: data, CreatedAt: p.Clock.Now().Unix()}
}

// Recorded is Change for a change whose pending row (Pend) the module
// wrote itself, in the transaction that checked its precondition (a
// certificate no gateway site uses).
func (p *Planner) Recorded(c *module.Call, f module.Finisher, kind string, data []byte, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error) {
	if err := planned(c); err != nil {
		return api.PlanStatus{}, err
	}
	ctx := c.Ctx
	st, err := p.apply(c, kind, subject, revision, steps...)
	if err != nil {
		if st.State == "rolled_back" || st.State == "rollback_failed" {
			if derr := p.Pending.Write(context.WithoutCancel(ctx), func(tx port.PendingRepo) error { return tx.DeletePending(c.RequestID) }); derr != nil {
				return st, fmt.Errorf("%w (and the pending change was not dropped: %v)", err, derr)
			}
		}
		return st, err
	}
	crashpoint("commit", kind)
	return st, f.Finish(context.WithoutCancel(ctx), c.RequestID, data)
}

// Query is the state of the plan the request requestID sent (NotFound:
// none): a request run again under the same id (a background renewal
// after a crash) learns whether its plan already went out.
func (p *Planner) Query(ctx context.Context, requestID string) (api.PlanStatus, error) {
	return p.Link.Query(ctx, Key(requestID))
}

// Apply sends steps as the plan of the request c is running and records
// the host agent's exec_log seq on c for the audit result. A plan the host agent
// did not commit is an error.
func (p *Planner) Apply(c *module.Call, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error) {
	return p.apply(c, "", subject, revision, steps...)
}

// apply is Apply for a change of kind (kind limits crash points in crash
// tests; empty for a plan without a pending change).
func (p *Planner) apply(c *module.Call, kind, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error) {
	if err := planned(c); err != nil {
		return api.PlanStatus{}, err
	}
	crashpoint("before", kind)
	st, err := p.Link.Apply(c.Ctx, api.Plan{RequestID: c.RequestID, Key: Key(c.RequestID), Subject: subject, Target: c.Grant.Resource.Target(),
		Revision: revision, Steps: steps})
	if err != nil {
		return st, err
	}
	crashpoint("after", kind)
	c.ExecSeq = st.ExecSeq
	if st.State != "committed" {
		return st, fault.User(fault.Conflict, "err.detail.service.plan_for", map[string]string{"plan": fmt.Sprint(st.Key), "value": fmt.Sprint(subject), "other": fmt.Sprint(st.State), "extra": fmt.Sprint(st.Error)}, "plan %s for %s: %s %s", st.Key, subject, st.State, st.Error)
	}
	return st, nil
}

// planned makes c's request a plan request: the plan settles it, so it
// must not have written ctl.db before (only its pending change may).
func planned(c *module.Call) error {
	if r := port.RequestOf(c.Ctx); r != nil && !r.Plan() {
		return fault.User(fault.Internal, "err.detail.service.request_wrote_ctl_database_plan_plan", map[string]string{"request": fmt.Sprint(r.ID)}, "request %s wrote the CTL database before its plan: a plan request writes only its pending change", r.ID)
	}
	return nil
}

// Ledger is the authorization audit as Settle needs it.
type Ledger interface {
	OpenIntents(ctx context.Context, upTo int64) ([]audit.Record, error)
	Append(ctx context.Context, r audit.Record) (int64, error)
	Committed(ctx context.Context, requestID string) (port.Commit, error)
}

// Settle writes the missing audit results of requests whose intent is at
// or below seq upTo (the head when this control service started, so requests
// running now are never touched): plan.query under the request's key
// tells what became of it. A committed plan is an ok result with its
// exec_log seq; a rolled-back plan, or none at all (the service stopped
// before sending one, or the request sent no plan), an error result
// AIR-INTERRUPTED, unless the request is a local write that committed
// in ctl.db (its mark in request_commits, written in the same
// transaction) and left no pending change: that is an ok result
// without an exec_log seq. A plan the host agent has not finished
// recovering is left for the next pass. It returns how many requests
// are still open.
//
// A pending change of the request is applied by the Finisher of its kind
// when the plan committed, and dropped otherwise.
func Settle(ctx context.Context, l Ledger, link Link, pend Pendings, fin map[string]module.Finisher, upTo int64) (open int, err error) {
	rs, err := l.OpenIntents(ctx, upTo)
	if err != nil {
		return 0, err
	}
	for _, r := range rs {
		res := audit.Record{Phase: audit.Result, RequestID: r.RequestID, Account: r.Account, Via: r.Via, Op: r.Op, Target: r.Target, Request: r.Request}
		st, qerr := link.Query(ctx, Key(r.RequestID))
		switch {
		case qerr == nil && st.State == "committed":
			res.Outcome, res.ExecSeq = "ok", st.ExecSeq
		case qerr == nil && st.State == "rolled_back":
			res.Outcome, res.Code = "error", string(api.CodeInterrupted)
			res.Detail = fmt.Sprintf("interrupted: plan rolled back (%s)", st.Error)
		case qerr == nil && st.State == "rollback_failed":
			res.Outcome, res.Code = "error", string(api.CodeInterrupted)
			res.Detail = fmt.Sprintf("interrupted: plan rollback failed (%s)", st.Error)
		case qerr == nil:
			open++ // the host agent is still recovering the plan
			continue
		case api.AsError(qerr).Code == api.CodeNotFound:
			local, err := localCommit(ctx, l, pend, r.RequestID)
			if err != nil {
				return open + 1, err
			}
			switch {
			case local.Done && local.Kind == "":
				res.Outcome, res.Detail = "ok", "settled: committed in the CTL database before the service stopped"
			case local.Done:
				res.Outcome, res.Code = "error", string(module.Code(fault.New(fault.Kind(local.Kind), "%s", local.Reason)))
				res.Detail = "settled: " + local.Reason
			default:
				res.Outcome, res.Code, res.Detail = "error", string(api.CodeInterrupted), "interrupted: no plan reached the host agent"
			}
		default:
			return open + 1, qerr
		}
		if err := settlePending(ctx, pend, fin, r.RequestID, res.Outcome == "ok"); err != nil {
			if ctx.Err() != nil || !isPermanentSettleError(err) {
				return open + 1, err
			}
			res.Outcome = "error"
			res.Code = string(module.Code(err))
			res.Detail = "settle failed: " + err.Error()
			if derr := pend.Write(context.WithoutCancel(ctx), func(tx port.PendingRepo) error {
				return tx.DeletePending(r.RequestID)
			}); derr != nil {
				return open + 1, derr
			}
		}
		if _, err := l.Append(context.WithoutCancel(ctx), res); err != nil {
			return open + 1, err
		}
	}
	return open, nil
}

// localCommit returns what a request with no plan at the host agent
// committed in ctl.db: its one write transaction and outcome, unless a
// pending change waits for a plan that never arrived.
func localCommit(ctx context.Context, l Ledger, pend Pendings, requestID string) (port.Commit, error) {
	c, err := l.Committed(ctx, requestID)
	if err != nil || !c.Done {
		return port.Commit{}, err
	}
	err = pend.Read(ctx, func(tx port.PendingRepo) error { _, err := tx.GetPending(requestID); return err })
	if errors.Is(err, fault.NotFound) {
		return c, nil
	}
	return port.Commit{}, err
}

// settlePending applies (committed) or drops the pending change a
// request left, if any.
func settlePending(ctx context.Context, pend Pendings, fin map[string]module.Finisher, requestID string, committed bool) error {
	var p port.Pending
	err := pend.Read(ctx, func(tx port.PendingRepo) error {
		var err error
		p, err = tx.GetPending(requestID)
		return err
	})
	if errors.Is(err, fault.NotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !committed {
		return pend.Write(ctx, func(tx port.PendingRepo) error { return tx.DeletePending(requestID) })
	}
	f, ok := fin[p.Kind]
	if !ok {
		return fmt.Errorf("pending change of request %s: %w for %q", requestID, ErrNoFinisher, p.Kind)
	}
	return f.Finish(ctx, requestID, p.Data)
}

// isPermanentSettleError classifies deterministic poison-pill errors in
// settlePending (missing finisher, corrupt pending payload, domain validation
// or conflict faults). Transient infrastructure errors (SQLITE_BUSY, I/O,
// cancellation) return false so Settle preserves plan_pending and retries.
func isPermanentSettleError(err error) bool {
	if errors.Is(err, ErrNoFinisher) || errors.Is(err, fault.Invalid) || errors.Is(err, fault.Conflict) || jsonstrict.Is(err) {
		return true
	}
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	return errors.As(err, &syn) || errors.As(err, &typ)
}

// crashpoint is the plan's crash-test hook: "ctl.plan:<point>", optionally
// limited to the plans of one change kind ("ctl.plan:before:service").
func crashpoint(point, kind string) {
	module.Crashpoint("ctl.plan:"+point, "ctl.plan:"+point+":"+kind)
}
