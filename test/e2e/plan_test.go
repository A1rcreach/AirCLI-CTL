package e2e_test

import (
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// addUnit installs unit with a drop-in of its own and registers the
// service planweb for it (a drop-in is only written for a registered
// service's unit).
func addUnit(t *testing.T, w *world.World, unit string) {
	t.Helper()
	if err := w.UnitFiles.Write(unit, []byte("[Service]\nExecStart=/usr/bin/sleep infinity\n"), true); err != nil {
		t.Fatal(err)
	}
	registerUnit(t, w, unit)
}

// registerUnit registers the service planweb with unit (no unit file).
func registerUnit(t *testing.T, w *world.World, unit string) {
	t.Helper()
	p := api.Plan{RequestID: "req-reg-" + unit, Key: "ctl:reg-" + unit, Subject: "planweb",
		Steps: []api.Step{{Intent: api.IntentServiceRegister, Target: "planweb", Payload: registration(unit)}}}
	if err := w.Daemon(api.OpPlanApply, p, nil); err != nil {
		t.Fatal(err)
	}
}

// sdRef names a systemd unit as a service's runtime object.
func sdRef(unit string) api.RuntimeRef {
	return api.RuntimeRef{Kind: "systemd", Systemd: &api.SystemdRef{Unit: unit}}
}

// registration is the payload of a managed service.register step on unit.
func registration(unit string) json.RawMessage {
	reg, _ := json.Marshal(api.ServiceRegistration{Home: "services", Dir: world.Root + "/services/planweb", Origin: "managed", Ref: sdRef(unit),
		RunUser: "ops", RunGroup: "ops", Program: "/usr/bin/sleep", Dirs: []string{}})
	return reg
}

func unitActive(w *world.World, unit string) string {
	if s, ok := w.Units.State[unit]; ok {
		return s.ActiveState
	}
	return "inactive"
}

func unitPlan(key string, steps ...api.Step) api.Plan {
	return api.Plan{RequestID: "req-" + key, Key: key, Subject: "planweb", Steps: steps}
}

// A plan runs whole under its idempotency key: sent again it is not run
// again, and plan.query reports the same operation.
func TestPlanApplyUnitsIdempotent(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	addUnit(t, w, "planweb.service")
	p := unitPlan("ctl:plan-0001", api.Step{Intent: api.IntentServiceEnable, Target: "planweb"},
		api.Step{Intent: api.IntentServiceStart, Target: "planweb"})
	var first, again api.PlanStatus
	if err := w.Daemon(api.OpPlanApply, p, &first); err != nil {
		t.Fatal(err)
	}
	if first.State != "committed" || first.OpID == "" {
		t.Fatalf("first: %+v", first)
	}
	if st := unitActive(w, "planweb.service"); st != "active" {
		t.Fatalf("unit %s after the plan", st)
	}
	if w.Units.State["planweb.service"].UnitFileState != "enabled" {
		t.Fatal("unit not enabled")
	}
	w.Units.State["planweb.service"].ActiveState = "inactive"
	if err := w.Daemon(api.OpPlanApply, p, &again); err != nil {
		t.Fatal(err)
	}
	if again.OpID != first.OpID || unitActive(w, "planweb.service") != "inactive" {
		t.Fatalf("the plan ran twice: %+v (unit %s)", again, unitActive(w, "planweb.service"))
	}
	var q api.PlanStatus
	if err := w.Daemon(api.OpPlanQuery, api.PlanQueryParams{Key: p.Key}, &q); err != nil {
		t.Fatal(err)
	}
	if q.OpID != first.OpID || q.State != "committed" {
		t.Fatalf("plan.query: %+v", q)
	}
	// every answer names the audit record of the request that ran the
	// plan: the first one, also for the repeat and the query
	audit := w.ExecAudit("root", api.AuditQuery{Limit: 50})
	var seq int64
	for _, a := range audit {
		if a.Op == "plan.apply" && a.OpID == first.OpID && seq == 0 {
			seq = a.Seq
		}
	}
	if seq == 0 || first.ExecSeq != seq || again.ExecSeq != seq || q.ExecSeq != seq {
		t.Fatalf("exec_seq: first %d, again %d, query %d, audit %d", first.ExecSeq, again.ExecSeq, q.ExecSeq, seq)
	}
}

// A business operation's authorization result names the host agent's audit
// record of the plan it sent (sshd.set end to end).
func TestSshdSetExecSeqTiesAudits(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Must("alice", api.OpSshdSet, api.SshdSetParams{Key: "MaxAuthTries", Value: "4"}, nil)
	recs := w.AuthzAudit("alice", api.AuditQuery{Limit: 200})
	var execSeq int64
	req := ""
	for _, r := range recs {
		if r.Op == "sshd.set" && r.Phase == "intent" {
			req = r.RequestID
		}
	}
	for _, r := range recs {
		if r.RequestID == req && r.Phase == "result" && r.Outcome == "ok" {
			execSeq = r.ExecSeq
		}
	}
	audit := w.ExecAudit("root", api.AuditQuery{Limit: 200})
	found := false
	for _, a := range audit {
		if a.Seq == execSeq && a.Op == "plan.apply" && a.Outcome == "ok" {
			found = true
		}
	}
	if execSeq <= 0 || !found {
		t.Fatalf("authorization result exec_seq %d does not name a plan.apply record", execSeq)
	}
}

// A failing step rolls the whole plan back: the earlier steps are undone.
func TestPlanApplyRollsBackWhole(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	addUnit(t, w, "planweb.service")
	p := unitPlan("ctl:plan-0002", api.Step{Intent: api.IntentServiceStart, Target: "planweb"},
		api.Step{Intent: api.IntentServiceStart, Target: "missing"})
	err := w.Daemon(api.OpPlanApply, p, nil)
	if err == nil {
		t.Fatal("a plan with a failing step succeeded")
	}
	if st := unitActive(w, "planweb.service"); st == "active" {
		t.Fatalf("first step not rolled back: unit %s", st)
	}
	var q api.PlanStatus
	if err := w.Daemon(api.OpPlanQuery, api.PlanQueryParams{Key: p.Key}, &q); err != nil {
		t.Fatal(err)
	}
	if q.State != "rolled_back" {
		t.Fatalf("plan.query: %+v", q)
	}
}

// The safety floor refuses before anything runs: a service on a
// protected unit (the host agent's, the control service's), a lifecycle step
// with an expect digest.
func TestPlanApplySafetyFloor(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	for _, c := range []struct {
		step api.Step
		code api.Code
	}{
		{api.Step{Intent: api.IntentServiceRegister, Target: "planweb", Payload: registration("airctld.service")}, api.CodeSafetyCheck},
		{api.Step{Intent: api.IntentServiceRegister, Target: "planweb", Payload: registration(world.ControlUnit)}, api.CodeSafetyCheck},
		{api.Step{Intent: api.IntentServiceStart, Target: "x", Expect: "abc"}, api.CodeInvalid},
	} {
		if got := world.Code(w.Daemon(api.OpPlanApply, unitPlan("ctl:plan-floor", c.step), nil)); got != c.code {
			t.Errorf("%+v: %s, want %s", c.step, got, c.code)
		}
	}
	var q api.PlanStatus
	if err := w.Daemon(api.OpPlanQuery, api.PlanQueryParams{Key: "ctl:plan-floor"}, &q); world.Code(err) != api.CodeNotFound {
		t.Fatalf("a refused plan left an operation: %+v %v", q, err)
	}
}

// plan.query: the idempotency lookup of the link protocol. A key no plan
// used is not found, a malformed key is refused, and only an admin
// caller (today root or an admin; the control service's link once link
// admission lands) may ask.
func TestPlanQuery(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var st api.PlanStatus
	if err := w.As("alice", api.OpPlanQuery, api.PlanQueryParams{Key: "ctl:never-sent-1"}, &st); world.Code(err) != api.CodeNotFound {
		t.Fatalf("unknown key: %v", err)
	}
	if err := w.As("root", api.OpPlanQuery, api.PlanQueryParams{Key: "bad key"}, &st); world.Code(err) != api.CodeInvalid {
		t.Fatalf("bad key: %v", err)
	}
	if err := w.As("bob", api.OpPlanQuery, api.PlanQueryParams{Key: "ctl:never-sent-1"}, &st); world.Code(err) != api.CodeDenied {
		t.Fatalf("an account of the user role asked: %v", err)
	}
}
