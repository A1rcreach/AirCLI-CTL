//go:build harness

package acceptance

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// R-*: desired vs actual state against real systemd. The CTL service
// reconciles: a pass on every daemon event (unit signals, owned drift,
// service changes), compared through state.service, corrections sent as
// plans; the fallback pass (reconcile.fallback_seconds) is not needed here.

// listenHelper is the service body for R-3: `helper accept-listen PORT`.
func listenHelper(port string) int {
	l, err := net.Listen("tcp", ":"+port)
	if err != nil {
		fmt.Println(err)
		return 1
	}
	defer l.Close()
	select {}
}

func planOf(t *testing.T, user string, names ...string) api.PlanResult {
	t.Helper()
	return decode[api.PlanResult](t, ok(t, user, append([]string{"reconcile", "plan"}, names...)...))
}

func driftOf(r api.PlanResult, svc string) map[string]api.DriftItem {
	out := map[string]api.DriftItem{}
	for _, s := range r.Services {
		if s.Name == svc {
			for _, d := range s.Drift {
				out[d.Field] = d
			}
		}
	}
	return out
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if cond() {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// stays asserts cond holds for longer than one loop interval.
func stays(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 25; i++ {
		if !cond() {
			t.Fatalf("%s changed", what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// allEvents lists every recorded event, page by page.
func allEvents(t *testing.T) []api.Event {
	t.Helper()
	var all []api.Event
	var since int64
	for {
		evs := decode[[]api.Event](t, ok(t, "adm1", "events", "--since", fmt.Sprint(since), "-n", "1000"))
		if len(evs) == 0 {
			return all
		}
		all = append(all, evs...)
		since = evs[len(evs)-1].Seq
	}
}

func eventSeen(t *testing.T, kind, subject string) bool {
	var since int64
	for {
		evs := decode[[]api.Event](t, ok(t, "adm1", "events", "--since", fmt.Sprint(since), "-n", "1000"))
		if len(evs) == 0 {
			return false
		}
		for _, e := range evs {
			if e.Kind == kind && e.Subject == subject {
				return true
			}
		}
		since = evs[len(evs)-1].Seq
	}
}

func eventCount(t *testing.T, kind, subject string) int {
	var since int64
	n := 0
	for {
		evs := decode[[]api.Event](t, ok(t, "adm1", "events", "--since", fmt.Sprint(since), "-n", "1000"))
		if len(evs) == 0 {
			return n
		}
		for _, e := range evs {
			if e.Kind == kind && e.Subject == subject {
				n++
			}
		}
		since = evs[len(evs)-1].Seq
	}
}

func removeSvc(t *testing.T, name string) {
	t.Cleanup(func() {
		_ = os.RemoveAll("/etc/systemd/system/" + name + ".service.d")
		_ = units(t).DaemonReload(context.Background())
		_ = as("adm1", "service", "set-desired", name, "--policy", "report", "--yes")
		_ = as("adm1", "service", "uninstall", name, "--yes")
		_ = as("adm1", "service", "delete", name, "--yes")
		_ = units(t).ResetFailed(context.Background(), name+".service")
	})
}

func TestR_1_StoppedOutsideAirctlConvergesUnderAuto(t *testing.T) {
	createDemo(t, "r1")
	removeSvc(t, "r1")
	ok(t, "alice", "service", "install", "r1", "--yes")
	ctx := context.Background()
	if _, err := units(t).Stop(ctx, "r1.service"); err != nil {
		t.Fatal(err)
	}
	d := driftOf(planOf(t, "alice", "r1"), "r1")["state"]
	if d.Expected != "running" || d.Actual != "inactive/dead" || d.Action != "start" || d.Risk != "low" || d.Permit != "report" {
		t.Fatalf("state drift %+v", d)
	}
	stays(t, "report policy", func() bool { a, _ := unitState(t, "r1.service"); return a == "inactive" })
	// the loop persisted the drift and reported it once although it saw
	// it on every pass since
	st := decode[api.ReconcileStatusResult](t, ok(t, "alice", "reconcile", "status", "r1"))
	if st.Drifted != 1 || len(st.Services) != 1 || st.Services[0].Drift[0].Field != "state" {
		t.Fatalf("reconcile status %+v", st)
	}
	// (install itself may have shown a transient drift: count from here)
	n0 := eventCount(t, "reconcile.drift", "r1")
	stays(t, "report policy", func() bool { a, _ := unitState(t, "r1.service"); return a == "inactive" })
	if n := eventCount(t, "reconcile.drift", "r1"); n0 == 0 || n != n0 {
		t.Fatalf("drift events %d then %d for an unchanged drift", n0, n)
	}
	ok(t, "alice", "service", "set-desired", "r1", "--policy", "auto", "--yes")
	waitFor(t, "r1 active again", func() bool { a, _ := unitState(t, "r1.service"); return a == "active" })
	if r := planOf(t, "alice", "r1"); r.Drifted != 0 {
		t.Fatalf("still drifted: %+v", r)
	}
	if err := units(t).Disable(ctx, "r1.service"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "r1 enabled again", func() bool { _, f := unitState(t, "r1.service"); return f == "enabled" })
	if !eventSeen(t, "reconcile.corrected", "r1") || !eventSeen(t, "reconcile.drift", "r1") {
		t.Fatal("no reconcile.drift / reconcile.corrected events for r1")
	}
	// the CTL service audits each correction as its own action; the
	// result names the daemon's audit record of the plan it sent
	recs := decode[[]api.DecisionRecord](t, ok(t, "adm1", "audit", "authz", "list", "-n", "500"))
	mine := map[string]bool{}
	for _, d := range recs {
		if d.Op == "reconcile.correct" && d.Phase == "intent" && d.User == "system:reconcile" && d.Via == "internal" && d.ReasonCode == "auto-correct" && strings.Contains(d.Reason, "(service r1)") {
			mine[d.RequestID] = true
		}
	}
	plans := map[int64]bool{}
	for _, a := range decode[[]api.AuditRecord](t, ok(t, "adm1", "audit", "exec", "list", "-n", "500")) {
		if a.Op == "plan.apply" && a.Outcome == "ok" && a.Rule == "builtin:ctl-link" {
			plans[a.Seq] = true
		}
	}
	n := 0
	for _, d := range recs {
		if mine[d.RequestID] && d.Phase == "result" && d.Outcome == "ok" && plans[d.ExecSeq] {
			n++
		}
	}
	if n < 2 {
		t.Fatalf("authorization audit has %d settled corrections of r1 tied to a plan.apply", n)
	}
	// airctl's own stop is intent, not drift.
	ok(t, "alice", "service", "stop", "r1", "--yes")
	stays(t, "r1 stopped by airctl", func() bool { a, _ := unitState(t, "r1.service"); return a == "inactive" })
	if r := planOf(t, "alice", "r1"); r.Drifted != 0 {
		t.Fatalf("airctl stop counted as drift: %+v", r)
	}
}

func TestR_2_RunAsDriftOnlyReported(t *testing.T) {
	createDemo(t, "r2")
	removeSvc(t, "r2")
	ok(t, "alice", "service", "install", "r2", "--yes")
	ok(t, "alice", "service", "set-desired", "r2", "--policy", "auto", "--yes")
	ctx := context.Background()
	if err := os.MkdirAll("/etc/systemd/system/r2.service.d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/etc/systemd/system/r2.service.d/zz.conf", []byte("[Service]\nUser=alice\nGroup=alice\nWorkingDirectory=/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := units(t).DaemonReload(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := units(t).Restart(ctx, "r2.service"); err != nil {
		t.Fatal(err)
	}
	f := driftOf(planOf(t, "adm1", "r2"), "r2")
	for field, actual := range map[string]string{"run_as.user": "alice", "run_as.group": "alice", "unit.dropins": "zz.conf"} {
		if d := f[field]; d.Risk != "high" || d.Permit != "report" || !strings.Contains(d.Actual, actual) {
			t.Errorf("%s: %+v", field, d)
		}
	}
	if d := f["process.uid"]; d.Risk != "high" || d.Permit != "report" {
		t.Errorf("process.uid: %+v", d)
	}
	stays(t, "identity drift untouched", func() bool { _, err := os.Stat("/etc/systemd/system/r2.service.d/zz.conf"); return err == nil })
	if _, err := units(t).Stop(ctx, "r2.service"); err != nil {
		t.Fatal(err)
	}
	stays(t, "auto must not start a unit with identity drift", func() bool { a, _ := unitState(t, "r2.service"); return a == "inactive" })
	if d := driftOf(planOf(t, "adm1", "r2"), "r2")["state"]; d.Blocked == "" || d.Permit != "report" {
		t.Fatalf("start not blocked: %+v", d)
	}
}

func TestR_3_Ports(t *testing.T) {
	ok(t, "alice", "service", "create", "r3", "--kind", "server", "--exec", helper, "--exec", "accept-listen",
		"--exec", "18081", "--port", "18081", "--port", "18082", "--yes")
	removeSvc(t, "r3")
	ok(t, "alice", "service", "install", "r3", "--yes")
	ok(t, "alice", "service", "set-desired", "r3", "--policy", "auto", "--yes")
	waitFor(t, "r3 listening", func() bool {
		_, has := driftOf(planOf(t, "alice", "r3"), "r3")["port:18081"]
		return !has
	})
	f := driftOf(planOf(t, "alice", "r3"), "r3")
	if d := f["port:18082"]; d.Actual != "not listening" || d.Risk != "medium" || d.Permit != "report" {
		t.Fatalf("port not listening: %+v", f)
	}
	l, err := net.Listen("tcp", ":18082") // held by another process (this test, root)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	d := driftOf(planOf(t, "alice", "r3"), "r3")["port:18082"]
	if d.Risk != "high" || d.Permit != "report" || !strings.Contains(d.Actual, fmt.Sprintf("pid %d", os.Getpid())) {
		t.Fatalf("foreign listener: %+v", d)
	}
	if _, err := units(t).Stop(context.Background(), "r3.service"); err != nil {
		t.Fatal(err)
	}
	stays(t, "auto must not start while a port is held by another process", func() bool { a, _ := unitState(t, "r3.service"); return a == "inactive" })
}

func TestR_4_ApplyRefusedWhenStateChanged(t *testing.T) {
	createDemo(t, "r4")
	removeSvc(t, "r4")
	ok(t, "alice", "service", "install", "r4", "--yes")
	ok(t, "alice", "service", "set-desired", "r4", "--policy", "apply", "--yes")
	ctx := context.Background()
	if _, err := units(t).Stop(ctx, "r4.service"); err != nil {
		t.Fatal(err)
	}
	stays(t, "apply policy waits for an admin", func() bool { a, _ := unitState(t, "r4.service"); return a == "inactive" })
	if p := planOf(t, "alice", "r4"); p.ID != "" {
		t.Fatalf("non-admin got an applicable plan: %+v", p)
	}
	p := planOf(t, "adm1", "r4")
	if p.ID == "" || driftOf(p, "r4")["state"].Permit != "apply" {
		t.Fatalf("plan %+v", p)
	}
	deny(t, api.CodeDenied, "alice", "reconcile", "apply", p.ID, "--yes")
	if _, err := units(t).Start(ctx, "r4.service"); err != nil {
		t.Fatal(err)
	}
	r := deny(t, api.CodeConflict, "adm1", "reconcile", "apply", p.ID, "--yes")
	if !strings.Contains(r.Err, "changed") {
		t.Fatalf("conflict message: %s", r)
	}
	if _, err := units(t).Stop(ctx, "r4.service"); err != nil {
		t.Fatal(err)
	}
	p = planOf(t, "adm1", "r4")
	res := decode[api.ApplyResult](t, ok(t, "adm1", "reconcile", "apply", p.ID, "--yes"))
	if len(res.Applied) != 1 || strings.Join(res.Applied[0].Actions, ",") != "start" {
		t.Fatalf("apply %+v", res)
	}
	if a, _ := unitState(t, "r4.service"); a != "active" {
		t.Fatalf("after apply: %s", a)
	}
	deny(t, api.CodeNotFound, "adm1", "reconcile", "apply", p.ID, "--yes")
}
