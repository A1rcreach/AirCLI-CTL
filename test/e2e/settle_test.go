package e2e_test

import (
	"context"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
)

// The Planner sends a request's plan under ctl:<request id> as the control
// service itself; the host agent commits it and the unit changes.
func TestPlannerAppliesUnderRequestKey(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	addUnit(t, w, "planweb.service")
	c := &module.Call{Ctx: context.Background(), RequestID: "20261212T0640-planner"}
	st, err := w.CTL.Planner.Apply(c, "planweb", 0, api.Step{Intent: api.IntentServiceStart, Target: "planweb"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Key != machine.Key(c.RequestID) || st.State != "committed" || unitActive(w, "planweb.service") != "active" {
		t.Fatalf("%+v, unit %s", st, unitActive(w, "planweb.service"))
	}
}

// A request a previous run left between intent and result is settled
// through plan.query: a committed plan becomes an ok result, a request
// whose plan never reached the host agent an interrupted error; requests
// above the head are left alone, and a second pass changes nothing.
func TestSettleOpenRequests(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	addUnit(t, w, "planweb.service")
	ctx := context.Background()
	intent := func(id string) {
		if _, err := w.CTL.Audit.Append(ctx, audit.Record{Phase: audit.Intent, RequestID: id, Account: "alice", Via: "cli", Op: "service.start", Decision: "allow"}); err != nil {
			t.Fatal(err)
		}
	}
	intent("20261212T0641-sent")
	var st api.PlanStatus
	if err := w.Daemon(api.OpPlanApply, api.Plan{RequestID: "20261212T0641-sent", Key: machine.Key("20261212T0641-sent"), Subject: "planweb",
		Steps: []api.Step{{Intent: api.IntentServiceStart, Target: "planweb"}}}, &st); err != nil {
		t.Fatal(err)
	}
	intent("20261212T0642-lost")
	head, err := w.CTL.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	intent("20261212T0643-running")
	if open, err := w.CTL.Settle(ctx, head); err != nil || open != 0 {
		t.Fatalf("settle: open %d, %v", open, err)
	}
	results := map[string]audit.Record{}
	rs, _ := w.CTL.Audit.List(ctx, 0, 0)
	for _, r := range rs {
		if r.Phase == audit.Result {
			results[r.RequestID] = r
		}
	}
	if r := results["20261212T0641-sent"]; r.Outcome != "ok" {
		t.Errorf("committed plan: %+v", r)
	}
	if r := results["20261212T0642-lost"]; r.Outcome != "error" || r.Code != string(api.CodeInterrupted) {
		t.Errorf("lost request: %+v", r)
	}
	if _, ok := results["20261212T0643-running"]; ok {
		t.Error("a request above the head was settled")
	}
	before := len(rs)
	if _, err := w.CTL.Settle(ctx, head); err != nil {
		t.Fatal(err)
	}
	if after, _ := w.CTL.Audit.List(ctx, 0, 0); len(after) != before {
		t.Errorf("second pass wrote %d records", len(after)-before)
	}
}

// plan.apply is internal: no account reaches it through the control service,
// not even an administrator.
func TestPlanApplyLinkOnly(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	p := unitPlan("ctl:plan-acct", api.Step{Intent: api.IntentServiceStart, Target: "x"})
	if got := world.Code(w.As("alice", api.OpPlanApply, p, nil)); got != api.CodeDenied {
		t.Fatalf("an administrator sent a plan through the control service: %s", got)
	}
}
