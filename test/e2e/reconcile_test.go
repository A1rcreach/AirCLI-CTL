package e2e_test

import (
	"context"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

func installed(t *testing.T, w *world.World, name string) {
	t.Helper()
	if err := create(w, "bob", name, nil); err != nil {
		t.Fatal(err)
	}
	w.Must("bob", api.OpServiceInstall, api.NameParams{Name: name}, nil)
}

func desired(t *testing.T, w *world.World, user, name string, mut func(*api.DesiredState)) error {
	t.Helper()
	var si api.ServiceInfo
	w.Must(user, api.OpServiceStatus, api.NameParams{Name: name}, &si)
	d := *si.Desired
	mut(&d)
	return w.As(user, api.OpServiceDesiredStateSet, api.ServiceSetDesiredParams{Name: name, Desired: d}, nil)
}

func plan(t *testing.T, w *world.World, user string, names ...string) api.PlanResult {
	t.Helper()
	var r api.PlanResult
	w.Must(user, api.OpReconcilePlan, api.ReconcilePlanParams{Services: names}, &r)
	return r
}

func fields(r api.PlanResult, svc string) map[string]api.DriftItem {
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

func active(t *testing.T, w *world.World, unit string) string {
	st, err := w.Units.Status(context.Background(), unit)
	if err != nil {
		return "not-found"
	}
	return st.ActiveState
}

func TestReconcileStoppedOutsideAirctlAuto(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.*")
	installed(t, w, "web")
	ctx := context.Background()
	if r := plan(t, w, "bob"); r.Drifted != 0 || r.ID != "" {
		t.Fatalf("in-sync plan %+v (non-admin plans get no id)", r)
	}
	_, _ = w.Units.Stop(ctx, "web.service") // behind airctl's back
	d := fields(plan(t, w, "bob", "web"), "web")["state"]
	if d.Action != "start" || d.Risk != "low" || d.Permit != "report" || d.Actual != "inactive/dead" {
		t.Fatalf("state drift %+v", d)
	}
	w.Pass(ctx) // report: nothing changes
	if active(t, w, "web.service") != "inactive" {
		t.Fatal("report policy changed the unit")
	}
	var st api.ReconcileStatusResult // the drift count of the health views
	w.Must("bob", api.OpReconcileStatus, api.ReconcilePlanParams{}, &st)
	if st.Drifted != 1 {
		t.Fatalf("drifted %d", st.Drifted)
	}
	if err := desired(t, w, "bob", "web", func(d *api.DesiredState) { d.Policy = "auto" }); err != nil {
		t.Fatal(err)
	}
	w.Pass(ctx)
	if active(t, w, "web.service") != "active" {
		t.Fatal("auto did not converge")
	}
	if r := plan(t, w, "bob"); r.Drifted != 0 {
		t.Fatalf("after auto: %+v", r)
	}
	// the control service audits the correction as its own action; its result
	// with the seq of the host agent audit record of its plan.apply
	audit := w.AuthzAudit("alice", api.AuditQuery{Limit: 200})
	found := false
	for _, a := range audit {
		if a.Op == "reconcile.correct" && a.Phase == "result" && a.Outcome == "ok" && a.ExecSeq > 0 && a.Account == module.ReconcilePrincipal && a.Via == "system" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no audit record for the correction: %+v", audit)
	}
	// Disabled behind airctl's back → re-enabled by auto.
	_ = w.Units.Disable(ctx, "web.service")
	w.Pass(ctx)
	if st, _ := w.Units.Status(ctx, "web.service"); st.UnitFileState != "enabled" {
		t.Fatalf("auto did not re-enable: %s", st.UnitFileState)
	}
	// airctl's own stop is intent, not drift.
	w.Must("bob", api.OpServiceStop, api.NameParams{Name: "web"}, nil)
	w.Pass(ctx)
	if active(t, w, "web.service") != "inactive" || plan(t, w, "bob").Drifted != 0 {
		t.Fatal("airctl stop was treated as drift")
	}
}

func TestReconcileAutoRateLimited(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.*")
	installed(t, w, "flap")
	ctx := context.Background()
	if err := desired(t, w, "bob", "flap", func(d *api.DesiredState) { d.Policy = "auto" }); err != nil {
		t.Fatal(err)
	}
	starts := 0
	for i := 0; i < 5; i++ {
		_, _ = w.Units.Stop(ctx, "flap.service")
		w.Pass(ctx)
		if active(t, w, "flap.service") == "active" {
			starts++
		}
	}
	if starts != 3 {
		t.Fatalf("auto corrections %d, want 3 per window", starts)
	}
	var evs []api.Event
	w.Must("bob", api.OpSystemEvents, api.EventsParams{Limit: 1000}, &evs)
	n := 0
	for _, e := range evs {
		if e.Kind == "service.correction_suppressed" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("suppressed events %d", n)
	}
}

func TestReconcileIdentityDriftOnlyReported(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.*")
	installed(t, w, "who")
	ctx := context.Background()
	if err := desired(t, w, "bob", "who", func(d *api.DesiredState) { d.Policy = "auto" }); err != nil {
		t.Fatal(err)
	}
	text, _, _ := w.UnitFiles.Read("who.service")
	_ = w.UnitFiles.Write("who.service", []byte(strings.Replace(string(text), "User=ops", "User=bob", 1)), false)
	_, _ = w.Units.Restart(ctx, "who.service")
	f := fields(plan(t, w, "alice", "who"), "who")
	for _, k := range []string{"unit.file", "run_as.user", "process.uid"} {
		if f[k].Risk != "high" || f[k].Permit != "report" {
			t.Errorf("%s: %+v", k, f[k])
		}
	}
	_, _ = w.Units.Stop(ctx, "who.service")
	w.Pass(ctx)
	if active(t, w, "who.service") != "inactive" {
		t.Fatal("auto started a unit with identity drift")
	}
	if d := fields(plan(t, w, "alice", "who"), "who")["state"]; d.Blocked.Key == "" || d.Permit != "report" {
		t.Fatalf("start not blocked: %+v", d)
	}
}

func TestReconcileApplyBoundToState(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.*")
	installed(t, w, "app")
	ctx := context.Background()
	if err := desired(t, w, "bob", "app", func(d *api.DesiredState) { d.Policy = "apply" }); err != nil {
		t.Fatal(err)
	}
	_, _ = w.Units.Stop(ctx, "app.service")
	w.Pass(ctx)
	if active(t, w, "app.service") != "inactive" {
		t.Fatal("apply policy acted on its own")
	}
	p := plan(t, w, "alice", "app")
	if p.ID == "" || p.Executable != 1 || fields(p, "app")["state"].Permit != "apply" {
		t.Fatalf("plan %+v", p)
	}
	if err := w.As("bob", api.OpReconcileApply, api.ReconcileApplyParams{PlanID: p.ID}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob apply: %v", err)
	}
	_, _ = w.Units.Start(ctx, "app.service") // state moves after the plan
	if err := w.As("alice", api.OpReconcileApply, api.ReconcileApplyParams{PlanID: p.ID}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("stale apply: %v", err)
	}
	_, _ = w.Units.Stop(ctx, "app.service")
	if err := w.As("alice", api.OpReconcileApply, api.ReconcileApplyParams{PlanID: p.ID}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("plans are single-use: %v", err)
	}
	p = plan(t, w, "alice", "app")
	var res api.ApplyResult
	w.Must("alice", api.OpReconcileApply, api.ReconcileApplyParams{PlanID: p.ID}, &res)
	if len(res.Applied) != 1 || res.Applied[0].Actions[0] != "start" || active(t, w, "app.service") != "active" {
		t.Fatalf("apply %+v", res)
	}
	// report policy: apply runs nothing.
	if err := desired(t, w, "bob", "app", func(d *api.DesiredState) { d.Policy = "report" }); err != nil {
		t.Fatal(err)
	}
	_, _ = w.Units.Stop(ctx, "app.service")
	p = plan(t, w, "alice", "app")
	w.Must("alice", api.OpReconcileApply, api.ReconcileApplyParams{PlanID: p.ID}, &res)
	if len(res.Applied) != 0 || active(t, w, "app.service") != "inactive" {
		t.Fatalf("report policy applied: %+v", res)
	}
}

func TestReconcilePorts(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.*")
	installed(t, w, "net")
	if err := update(t, w, "bob", "net", func(s *api.ServiceSpec) { s.ListenPorts = []int{8080, 8081}; s.DependsOn = []string{"db.service"} }); err != nil {
		t.Fatal(err)
	}
	w.Procs.Listen = []spi.Listener{{Port: 8080, PID: 9, UID: 1001, Unit: "net.service"}, {Port: 8081, PID: 77, UID: 0, Unit: "squat.service"}}
	f := fields(plan(t, w, "bob", "net"), "net")
	if _, ok := f["port:8080"]; ok || f["port:8081"].Risk != "high" || !strings.Contains(f["port:8081"].Actual, "squat.service") {
		t.Fatalf("ports %+v", f)
	}
	w.Procs.Listen = nil
	f = fields(plan(t, w, "bob", "net"), "net")
	if f["port:8080"].Actual != "not listening" || len(f) != 2 {
		t.Fatalf("depends_on must not produce drift; got %+v", f)
	}
	var si api.ServiceInfo
	w.Must("bob", api.OpServiceStatus, api.NameParams{Name: "net"}, &si)
	if strings.Join(si.DependsOn, ",") != "db.service" {
		t.Fatalf("status %+v", si)
	}
}

func TestSetDesiredRules(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.*")
	installed(t, w, "plain")
	if err := desired(t, w, "bob", "plain", func(d *api.DesiredState) { d.State = "paused" }); world.Code(err) != api.CodeInvalid {
		t.Fatalf("bad state: %v", err)
	}
	if err := update(t, w, "bob", "plain", func(s *api.ServiceSpec) { s.ListenPorts = []int{70000} }); world.Code(err) != api.CodeInvalid {
		t.Fatalf("bad port: %v", err)
	}
	// A service lives in a configured managed root, not anywhere.
	if err := create(w, "alice", "sys", func(s *api.ServiceSpec) {
		s.Home = "nowhere"
		s.Runtime.Systemd.Exec.Argv = []string{"/aircreach/nowhere/sys/run"}
	}); world.Code(err) != api.CodeInvalid {
		t.Fatalf("create in an unknown root: %v", err)
	}
	// A service under a sandbox grant is not plain: no auto, and only admins.
	if err := create(w, "alice", "sys", func(s *api.ServiceSpec) { s.Runtime.Systemd.Unit.Hardening = "relaxed" }); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceSandboxGrant, api.GrantSandboxParams{Name: "sys", Reason: "jit"}, nil)
	_ = w.Files.SetOwnerMode("/aircreach/services/sys", 0o755, 0, 0)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "sys"}, nil)
	if err := desired(t, w, "alice", "sys", func(d *api.DesiredState) { d.Policy = "auto" }); world.Code(err) != api.CodeInvalid {
		t.Fatalf("auto on privileged: %v", err)
	}
	if err := desired(t, w, "alice", "sys", func(d *api.DesiredState) { d.Policy = "apply" }); err != nil {
		t.Fatal(err)
	}
	if err := w.As("bob", api.OpServiceDesiredStateSet, api.ServiceSetDesiredParams{Name: "sys"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob on privileged: %v", err)
	}
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "ext", Paths: []string{"/opt/ext"}, Ref: sdRef("ext.service"), Ports: []int{9000}}, nil)
	if err := desired(t, w, "alice", "ext", func(d *api.DesiredState) { d.Policy = "apply" }); world.Code(err) != api.CodeInvalid {
		t.Fatalf("registration policy apply: %v", err)
	}
	f := fields(plan(t, w, "alice", "ext"), "ext")
	if f["unit"].Permit != "report" || f["port:9000"].Permit != "report" {
		t.Fatalf("registration drift %+v", f)
	}
}

func countEvents(t *testing.T, w *world.World, kind, subject string) int {
	t.Helper()
	var evs []api.Event
	w.Must("alice", api.OpSystemEvents, api.EventsParams{Limit: 10000}, &evs)
	n := 0
	for _, e := range evs {
		if e.Kind == kind && e.Subject == subject {
			n++
		}
	}
	return n
}

// Drift is persisted per service; an unchanged drift is news once, even
// across 100 passes and a daemon restart; convergence is news once too.
func TestDriftStatePersistedAndReportedOnce(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.*")
	installed(t, w, "web")
	ctx := context.Background()
	w.Pass(ctx)
	var st api.ReconcileStatusResult
	w.Must("bob", api.OpReconcileStatus, api.ReconcilePlanParams{}, &st)
	if len(st.Services) != 1 || st.Drifted != 0 || st.Services[0].CheckedAt == 0 {
		t.Fatalf("in sync status %+v", st)
	}
	_, _ = w.Units.Stop(ctx, "web.service")
	for i := 0; i < 100; i++ {
		w.Pass(ctx)
	}
	if n := countEvents(t, w, "service.drifted", "web"); n != 1 {
		t.Fatalf("drift events %d after 100 unchanged passes", n)
	}
	w.Restart()
	w.Pass(ctx)
	if n := countEvents(t, w, "service.drifted", "web"); n != 1 {
		t.Fatalf("drift events %d after restart", n)
	}
	w.Must("bob", api.OpReconcileStatus, api.ReconcilePlanParams{Services: []string{"web"}}, &st)
	if st.Drifted != 1 || st.Services[0].Drift[0].Field != "state" || st.Services[0].Since > st.Services[0].CheckedAt {
		t.Fatalf("status %+v", st)
	}
	_, _ = w.Units.Start(ctx, "web.service")
	w.Pass(ctx)
	w.Pass(ctx)
	if n := countEvents(t, w, "service.converged", "web"); n != 1 {
		t.Fatalf("converged events %d", n)
	}
	if err := w.As("bob", api.OpReconcileStatus, api.ReconcilePlanParams{Services: []string{"nope"}}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("unknown service: %v", err)
	}
	// deleting the service drops its drift state
	w.Must("bob", api.OpServiceUninstall, api.ServiceUninstallParams{Name: "web"}, nil)
	w.Must("bob", api.OpServiceDelete, api.NameParams{Name: "web"}, nil)
	w.Pass(ctx) // service.deleted triggers it in the service
	w.Must("bob", api.OpReconcileStatus, api.ReconcilePlanParams{}, &st)
	if len(st.Services) != 0 {
		t.Fatalf("drift outlived the service: %+v", st)
	}
}
