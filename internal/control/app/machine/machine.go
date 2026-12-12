// Package machine is how the control plane changes the machine: a
// business operation renders its change into a plan of machine intents
// and the Planner sends it over the link under the idempotency key
// ctl:<request id>. The daemon runs the plan whole; the dispatcher then
// writes the request's audit result with the daemon's exec_log seq. A
// CTL service that stopped between its audit intent and that result
// settles the request after a restart through plan.query (Settle).
package machine

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Link sends plans to the daemon and asks after them.
type Link interface {
	Apply(ctx context.Context, p api.Plan) (api.PlanStatus, error)
	Query(ctx context.Context, key string) (api.PlanStatus, error)
}

// Key is the idempotency key of the plan a request sends.
func Key(requestID string) string { return "ctl:" + requestID }

// Planner sends a request's plan.
type Planner struct {
	Link Link
}

// Apply sends steps as the plan of the request c is running and records
// the daemon's exec_log seq on c for the audit result. A plan the daemon
// did not commit is an error.
func (p *Planner) Apply(c *module.Call, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error) {
	crashpoint("before")
	st, err := p.Link.Apply(c.Ctx, api.Plan{RequestID: c.RequestID, Key: Key(c.RequestID), Subject: subject, Revision: revision, Steps: steps})
	if err != nil {
		return st, err
	}
	crashpoint("after")
	c.ExecSeq = st.ExecSeq
	if st.State != "committed" {
		return st, fault.New(fault.Conflict, "plan %s for %s: %s %s", st.Key, subject, st.State, st.Error)
	}
	return st, nil
}

// Ledger is the authorization audit as Settle needs it.
type Ledger interface {
	List(ctx context.Context, after int64, limit int) ([]audit.Record, error)
	Append(ctx context.Context, r audit.Record) (int64, error)
}

// Settle writes the missing audit results of requests whose intent is at
// or below seq upTo (the head when this CTL service started, so requests
// running now are never touched): plan.query under the request's key
// tells what became of it. A committed plan is an ok result with its
// exec_log seq; a rolled-back plan, or none at all (the service stopped
// before sending one, or the request sent no plan), an error result
// AIR-INTERRUPTED. A plan the daemon has not finished
// recovering is left for the next pass. It returns how many requests
// are still open.
func Settle(ctx context.Context, l Ledger, link Link, upTo int64) (open int, err error) {
	rs, err := l.List(ctx, 0, 0)
	if err != nil {
		return 0, err
	}
	done := map[string]bool{}
	for _, r := range rs {
		if r.Phase == audit.Result {
			done[r.RequestID] = true
		}
	}
	for _, r := range rs {
		if r.Seq > upTo || r.Phase != audit.Intent || done[r.RequestID] {
			continue
		}
		res := audit.Record{Phase: audit.Result, RequestID: r.RequestID, User: r.User, Via: r.Via, Op: r.Op, Request: r.Request}
		st, qerr := link.Query(ctx, Key(r.RequestID))
		switch {
		case qerr == nil && st.State == "committed":
			res.Outcome, res.ExecSeq = "ok", st.ExecSeq
		case qerr == nil && st.State == "rolled_back":
			res.Outcome, res.Code = "error", string(api.CodeInterrupted)
			res.Reason = fmt.Sprintf("interrupted: plan rolled back (%s)", st.Error)
		case qerr == nil:
			open++ // the daemon is still recovering the plan
			continue
		case api.AsError(qerr).Code == api.CodeNotFound:
			res.Outcome, res.Code, res.Reason = "error", string(api.CodeInterrupted), "interrupted: no plan reached the daemon"
		default:
			return open + 1, qerr
		}
		if _, err := l.Append(context.WithoutCancel(ctx), res); err != nil {
			return open + 1, err
		}
		done[r.RequestID] = true
	}
	return open, nil
}
