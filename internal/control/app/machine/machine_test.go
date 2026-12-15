package machine

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// ledger is the audit chain in memory; marks are the requests that
// committed a ctl.db write and have no result yet (request_commits).
type ledger struct {
	recs  []audit.Record
	marks map[string]bool
	kinds map[string]string // the fault kind a committed request failed with
}

func (l *ledger) Committed(_ context.Context, id string) (port.Commit, error) {
	if !l.marks[id] {
		return port.Commit{}, nil
	}
	return port.Commit{Done: true, Kind: l.kinds[id], Reason: "wrong password"}, nil
}

// OpenIntents is the repository's query over the in-memory records.
func (l *ledger) OpenIntents(_ context.Context, upTo int64) ([]audit.Record, error) {
	done := map[string]bool{}
	for _, r := range l.recs {
		if r.Phase == audit.Result {
			done[r.RequestID] = true
		}
	}
	var out []audit.Record
	for _, r := range l.recs {
		if r.Phase == audit.Intent && r.Seq <= upTo && !done[r.RequestID] {
			out = append(out, r)
		}
	}
	return out, nil
}
func (l *ledger) Append(_ context.Context, r audit.Record) (int64, error) {
	r.Seq = int64(len(l.recs) + 1)
	l.recs = append(l.recs, r)
	if r.Phase == audit.Result {
		delete(l.marks, r.RequestID)
	}
	return r.Seq, nil
}

type link map[string]api.PlanStatus

func (k link) Apply(context.Context, api.Plan) (api.PlanStatus, error) { return api.PlanStatus{}, nil }
func (k link) Query(_ context.Context, key string) (api.PlanStatus, error) {
	if st, ok := k[key]; ok {
		return st, nil
	}
	return api.PlanStatus{}, &api.Error{Code: api.CodeNotFound}
}

type pendings map[string]port.Pending

func (p pendings) PutPending(x port.Pending) error { p[x.RequestID] = x; return nil }
func (p pendings) GetPending(id string) (port.Pending, error) {
	if x, ok := p[id]; ok {
		return x, nil
	}
	return port.Pending{}, fault.NotFound
}
func (p pendings) DeletePending(id string) error                                  { delete(p, id); return nil }
func (p pendings) Read(_ context.Context, fn func(port.PendingRepo) error) error  { return fn(p) }
func (p pendings) Write(_ context.Context, fn func(port.PendingRepo) error) error { return fn(p) }

// finisher commits a change once per request: like a module's Finisher it
// deletes the pending row in the same step.
type finisher struct {
	p       pendings
	applied map[string]int
}

func (f *finisher) Finish(_ context.Context, id string, data []byte) error {
	f.applied[id+"="+string(data)]++
	return f.p.DeletePending(id)
}

// Settle applies the pending change of a committed plan, drops the one of
// a rolled-back plan and of a plan that never reached the host agent, and a
// second (and third) run changes nothing: no change applied twice, no
// second audit result.
func TestSettlePendingIdempotent(t *testing.T) {
	l := &ledger{recs: []audit.Record{
		{Seq: 1, Phase: audit.Intent, RequestID: "ok", Op: "service.create"},
		{Seq: 2, Phase: audit.Intent, RequestID: "back", Op: "service.create"},
		{Seq: 3, Phase: audit.Intent, RequestID: "lost", Op: "service.create"},
	}}
	k := link{Key("ok"): {State: "committed", ExecSeq: 9}, Key("back"): {State: "rolled_back"}}
	p := pendings{}
	for _, id := range []string{"ok", "back", "lost"} {
		p[id] = port.Pending{RequestID: id, Kind: "service", Data: []byte(id)}
	}
	f := &finisher{p: p, applied: map[string]int{}}
	for run := 1; run <= 3; run++ {
		open, err := Settle(context.Background(), l, k, p, map[string]module.Finisher{"service": f}, 3)
		if err != nil || open != 0 {
			t.Fatalf("run %d: open %d, %v", run, open, err)
		}
		if len(p) != 0 {
			t.Fatalf("run %d: pending left %v", run, p)
		}
		if len(f.applied) != 1 || f.applied["ok=ok"] != 1 {
			t.Fatalf("run %d: applied %v", run, f.applied)
		}
		if len(l.recs) != 6 {
			t.Fatalf("run %d: %d audit records, want 3 intents and 3 results", run, len(l.recs))
		}
	}
	for _, r := range l.recs[3:] {
		want := map[string]string{"ok": "ok", "back": "error", "lost": "error"}[r.RequestID]
		if r.Outcome != want || (r.RequestID == "ok" && r.ExecSeq != 9) {
			t.Errorf("result %+v", r)
		}
	}
}

// A request no plan reached is settled by what it committed in ctl.db:
// a marked local write without a pending change is ok (no exec_log seq),
// or the error it failed with after committing (a counted failed login);
// an unmarked one, or one whose pending change waited for a plan, is
// AIR-INTERRUPTED (and the pending change is dropped).
func TestSettleLocalCommit(t *testing.T) {
	l := &ledger{recs: []audit.Record{
		{Seq: 1, Phase: audit.Intent, RequestID: "local", Op: "identity.account.role.add"},
		{Seq: 2, Phase: audit.Intent, RequestID: "none", Op: "identity.account.role.add"},
		{Seq: 3, Phase: audit.Intent, RequestID: "planned", Op: "service.create"},
		{Seq: 4, Phase: audit.Intent, RequestID: "denied", Op: "identity.login"},
	}, marks: map[string]bool{"local": true, "planned": true, "denied": true}, kinds: map[string]string{"denied": string(fault.Denied)}}
	p := pendings{"planned": {RequestID: "planned", Kind: "service", Data: []byte("x")}}
	f := &finisher{p: p, applied: map[string]int{}}
	if open, err := Settle(context.Background(), l, link{}, p, map[string]module.Finisher{"service": f}, 4); err != nil || open != 0 {
		t.Fatalf("open %d, %v", open, err)
	}
	want := map[string]string{"local": "ok", "none": string(api.CodeInterrupted), "planned": string(api.CodeInterrupted), "denied": string(api.CodeDenied)}
	for _, r := range l.recs[4:] {
		got := r.Outcome
		if got == "error" {
			got = r.Code
		}
		if got != want[r.RequestID] || r.ExecSeq != 0 {
			t.Errorf("result %+v", r)
		}
	}
	if len(p) != 0 || len(f.applied) != 0 || len(l.marks) != 0 {
		t.Errorf("pending %v applied %v marks %v", p, f.applied, l.marks)
	}
}
