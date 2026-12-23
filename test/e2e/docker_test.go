package e2e_test

import (
	"context"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/docker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

// dockerState is an engine with one healthy container and an image,
// network and volume beside it.
func dockerState() fakedocker.State {
	at := time.Unix(1796112000, 0)
	return fakedocker.State{
		Containers: []fakedocker.Container{{ID: fakedocker.ID("web"), Name: "web", Image: "nginx:1.27", ImageID: "sha256:" + strings.Repeat("a", 64),
			Status: "running", Health: "healthy", RestartPolicy: "unless-stopped", Memory: 256 << 20,
			Ports:  []fakedocker.Port{{ContainerPort: 80, Proto: "tcp", HostIP: "0.0.0.0", HostPort: 8080}},
			Mounts: []fakedocker.Mount{{Type: "bind", Source: "/srv/web-data", Destination: "/usr/share/nginx/html", RW: false}},
			Logs:   []fakedocker.LogEntry{{At: at, Text: "ready"}, {At: at.Add(time.Second), Stderr: true, Text: "token=hunter2 seen"}}}},
		Images:   []fakedocker.Image{{ID: "sha256:" + strings.Repeat("a", 64), Tags: []string{"nginx:1.27"}, Size: 1 << 20, Created: 1796000000}},
		Networks: []fakedocker.Network{{ID: strings.Repeat("b", 64), Name: "bridge", Driver: "bridge", Scope: "local"}},
		Volumes:  []fakedocker.Volume{{Name: "data", Driver: "local", Mountpoint: "/var/lib/docker/volumes/data/_data"}},
	}
}

func dockerStatus(t *testing.T, w *world.World) api.RuntimeStatus {
	t.Helper()
	var r api.RuntimeListResult
	w.Must("bob", api.OpRuntimeList, api.Empty{}, &r)
	if r.Runtimes["systemd"].State != "ready" {
		t.Fatalf("systemd: %+v", r.Runtimes)
	}
	return r.Runtimes["docker"]
}

// The Docker runtime's four states follow the socket, the engine's units
// and its answers; only a stopped engine can be started, by an admin,
// through a plan whose start must leave it ready.
func TestDockerRuntimeStates(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if st := dockerStatus(t, w); st.State != "not_installed" || st.Endpoint != w.DockerSocket {
		t.Fatalf("no engine: %+v", st)
	}
	if err := w.As("alice", api.OpRuntimeDockerInventory, api.Empty{}, nil); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("inventory without an engine: %v", err)
	}
	if err := w.As("alice", api.OpRuntimeStart, api.RuntimeStartParams{Runtime: "docker"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("start of an engine that is not installed: %v", err)
	}
	_ = w.Files.WriteFile("/etc/systemd/system/docker.service", []byte("[Service]\nExecStart=/usr/bin/dockerd\n"), 0o644, 0, 0)
	if st := dockerStatus(t, w); st.State != "stopped" || st.Reason.Key != "err.detail.docker.unit_state" || st.Reason.Args["state"] != "inactive" {
		t.Fatalf("installed engine, unit inactive: %+v", st)
	}
	if err := w.As("bob", api.OpRuntimeStart, api.RuntimeStartParams{Runtime: "docker"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("non-admin start: %v", err)
	}
	// a start that does not bring the engine up rolls back
	settle := docker.StartSettle
	docker.StartSettle.Attempts = 2
	defer func() { docker.StartSettle = settle }()
	if err := w.As("alice", api.OpRuntimeStart, api.RuntimeStartParams{Runtime: "docker"}, nil); err == nil {
		t.Fatal("start without an engine answering succeeded")
	}
	if unitActive(w, "docker.service") == "active" {
		t.Fatal("failed start left docker.service active")
	}
	w.Units.OnStart = map[string]func(){"docker.service": func() { w.StartDocker(dockerState(), fakedocker.Options{}) }}
	w.Must("alice", api.OpRuntimeStart, api.RuntimeStartParams{Runtime: "docker"}, nil)
	if st := dockerStatus(t, w); st.State != "ready" || !strings.Contains(st.Version, "29.1.0") {
		t.Fatalf("started engine: %+v", st)
	}
	if err := w.As("alice", api.OpRuntimeStart, api.RuntimeStartParams{Runtime: "docker"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("start of a ready engine: %v", err)
	}
	var inv api.DockerInventory
	w.Must("alice", api.OpRuntimeDockerInventory, api.Empty{}, &inv)
	if len(inv.Images) != 1 || inv.Images[0].Tags[0] != "nginx:1.27" || len(inv.Networks) != 1 || inv.Volumes[0].Name != "data" {
		t.Fatalf("inventory: %+v", inv)
	}
	if err := w.As("bob", api.OpRuntimeDockerInventory, api.Empty{}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("non-admin inventory: %v", err)
	}
}

// An engine that refuses airctl (an authorization plugin) or is older
// than the API airctl needs is unreachable, with the engine's reason.
func TestDockerRuntimeUnreachable(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	e := w.StartDocker(dockerState(), fakedocker.Options{Deny: true})
	if st := dockerStatus(t, w); st.State != "unreachable" || st.Reason.Key != "err.detail.docker.unreachable" || !strings.Contains(st.Reason.Args["detail"], "authorization") {
		t.Fatalf("denied: %+v", st)
	}
	_ = e.Close()
	w.StartDocker(dockerState(), fakedocker.Options{APIVersion: "1.40", MinAPIVersion: "1.24"})
	if st := dockerStatus(t, w); st.State != "unreachable" || st.Reason.Key != "err.detail.docker.unreachable" || !strings.Contains(st.Reason.Args["detail"], "older than") {
		t.Fatalf("old engine: %+v", st)
	}
}

// A container is registered as a service by name: the control service
// resolves its ID from the candidates; the service is observed only
// (airctl never acts on a registration), with its logs (redacted), a
// sample, and drift that is reported only.
func TestDockerServiceObserved(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	e := w.StartDocker(dockerState(), fakedocker.Options{})
	var cands api.CandidatesResult
	w.Must("alice", api.OpServiceCandidates, api.Empty{}, &cands)
	if !slices.ContainsFunc(cands.Candidates, func(c api.Candidate) bool {
		return c.Ref.Docker != nil && c.Ref.Docker.Name == "web" && c.Ref.Docker.ID == fakedocker.ID("web")
	}) {
		t.Fatalf("candidates: %+v", cands)
	}
	reg := api.ServiceRegisterParams{Name: "web", Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "web"}}}
	bad := reg
	bad.Run = api.RunIdentity{User: "ops", Group: "ops"}
	if err := w.As("alice", api.OpServiceRegister, bad, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("container with a run identity: %v", err)
	}
	missing := reg
	missing.Name, missing.Ref.Docker = "ghost", &api.DockerRef{Name: "ghost"}
	if err := w.As("alice", api.OpServiceRegister, missing, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("unknown container: %v", err)
	}
	w.Must("alice", api.OpServiceRegister, reg, nil)
	if err := w.As("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "web2", Ref: reg.Ref}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("container registered twice: %v", err)
	}
	var info api.ServiceInfo
	w.Must("alice", api.OpServiceStatus, api.NameParams{Name: "web"}, &info)
	d := info.Native
	if info.Runtime != "docker" || info.Ref.Docker == nil || info.Ref.Docker.ID != fakedocker.ID("web") || info.Phase != "running" ||
		d == nil || d.Docker == nil || d.Docker.Image != "nginx:1.27" || d.Docker.Health != "healthy" || d.Docker.Restart != "unless-stopped" ||
		len(d.Docker.Mounts) != 1 || d.Docker.Ports[0].HostPort != 8080 {
		t.Fatalf("status: %+v native %+v", info, d)
	}
	// a registration: no lifecycle operation, whatever the container could do
	for _, op := range []string{"start", "stop", "restart", "reload", "enable", "disable"} {
		if c := info.Capabilities.Ops[op]; c.OK || c.Reason.Key != "err.detail.service.registered" {
			t.Fatalf("%s of a registered container: %+v", op, c)
		}
	}
	if err := w.As("alice", api.OpServiceStop, api.NameParams{Name: "web"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("stop of a registered container: %v", err)
	}
	var logs api.LogsResult
	w.Must("alice", api.OpServiceLogs, api.ServiceLogsParams{Name: "web", Tail: 10}, &logs)
	if len(logs.Lines) != 2 || logs.Lines[0].Text != "ready" || strings.Contains(logs.Lines[1].Text, "hunter2") || logs.Cursor == "" {
		t.Fatalf("logs: %+v", logs)
	}
	var s api.Sample
	w.Must("alice", api.OpServiceStats, api.NameParams{Name: "web"}, &s)
	if s.CPUNanos <= 0 || s.MemBytes <= 0 || s.MemLimit != 256<<20 || s.At == 0 {
		t.Fatalf("sample: %+v", s)
	}
	var plan api.PlanResult
	w.Must("alice", api.OpReconcilePlan, api.ReconcilePlanParams{Services: []string{"web"}}, &plan)
	if plan.Drifted != 0 {
		t.Fatalf("healthy container drifted: %+v", plan)
	}
	c, _ := e.ContainerByName("web")
	c.Status, c.Health, c.ExitCode = "exited", "", 137
	e.Set(c)
	w.Must("alice", api.OpReconcilePlan, api.ReconcilePlanParams{Services: []string{"web"}}, &plan)
	if len(plan.Services) != 1 || len(plan.Services[0].Drift) != 1 || plan.Services[0].Drift[0].Action != "start" ||
		plan.Services[0].Drift[0].Permit != "report" || plan.Executable != 0 {
		t.Fatalf("exited container: %+v", plan)
	}
	e.Remove(fakedocker.ID("web"))
	w.Must("alice", api.OpReconcilePlan, api.ReconcilePlanParams{Services: []string{"web"}}, &plan)
	if len(plan.Services) != 1 || plan.Services[0].Drift[0].Actual != "absent" || plan.Services[0].Drift[0].Risk != "high" {
		t.Fatalf("removed container: %+v", plan)
	}
}

// adoptContainer adopts the container named name as a service of the
// same name: a dry run first, then the run with its preview.
func adoptContainer(t *testing.T, w *world.World, name string) api.ServiceAdoptResult {
	t.Helper()
	p := api.ServiceAdoptParams{Source: "container", Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: name}}, Name: name, DryRun: true}
	var dry, res api.ServiceAdoptResult
	w.Must("alice", api.OpServiceAdopt, p, &dry)
	p.DryRun, p.Preview = false, dry.Preview
	w.Must("alice", api.OpServiceAdopt, p, &res)
	return res
}

func containerStatus(w *world.World, name string) string {
	c, _ := w.Docker.ContainerByName(name)
	return c.Status
}

func drift(t *testing.T, w *world.World, name string) []api.DriftItem {
	t.Helper()
	var plan api.PlanResult
	w.Must("alice", api.OpReconcilePlan, api.ReconcilePlanParams{Services: []string{name}}, &plan)
	if len(plan.Services) != 1 {
		t.Fatalf("plan of %s: %+v", name, plan)
	}
	return plan.Services[0].Drift
}

// A container is adopted by name: the dry run writes nothing, the run
// records the container's ID, restart policy and observed state (an
// adoption starts and stops nothing); install, uninstall and backup do
// not apply to it; reload and enable are unsupported.
func TestDockerAdopt(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	e := w.StartDocker(dockerState(), fakedocker.Options{})
	p := api.ServiceAdoptParams{Source: "container", Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "web"}}, Name: "web", DryRun: true}
	var dry api.ServiceAdoptResult
	w.Must("alice", api.OpServiceAdopt, p, &dry)
	if d := dry.Spec.Runtime.Docker; dry.Preview == "" || d == nil || d.ID != fakedocker.ID("web") || d.Restart != "unless-stopped" ||
		dry.Spec.Desired.State != "running" || dry.Spec.Desired.Enabled != nil {
		t.Fatalf("dry run: %+v", dry)
	}
	if err := w.As("alice", api.OpServiceShow, api.NameParams{Name: "web"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("the dry run recorded the service: %v", err)
	}
	if err := w.Daemon(api.OpStateService, api.StateServiceParams{Names: []string{"web"}}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("the dry run registered the service with the host agent: %v", err)
	}
	for _, r := range e.Requests() {
		if strings.HasSuffix(r, "/start") || strings.HasSuffix(r, "/stop") || strings.HasSuffix(r, "/restart") {
			t.Fatalf("the dry run acted on the engine: %s", r)
		}
	}
	p.DryRun = false
	if err := w.As("alice", api.OpServiceAdopt, p, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("adopt without a preview: %v", err)
	}
	p.Preview = "0"
	if err := w.As("alice", api.OpServiceAdopt, p, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("adopt with a stale preview: %v", err)
	}
	if err := w.As("bob", api.OpServiceAdopt, p, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("non-admin adopt: %v", err)
	}
	p.Preview = dry.Preview
	var res api.ServiceAdoptResult
	w.Must("alice", api.OpServiceAdopt, p, &res)
	if res.OpID == "" || containerStatus(w, "web") != "running" {
		t.Fatalf("adopt: %+v (%s)", res, containerStatus(w, "web"))
	}
	var info api.ServiceInfo
	w.Must("alice", api.OpServiceStatus, api.NameParams{Name: "web"}, &info)
	if info.Origin != "adopted" || info.Runtime != "docker" || info.Phase != "running" || info.Target != "" || info.Desired.State != "running" {
		t.Fatalf("adopted: %+v", info)
	}
	if len(drift(t, w, "web")) != 0 {
		t.Fatalf("adopted container drifted: %+v", drift(t, w, "web"))
	}
	for op, code := range map[api.Op]api.Code{api.OpServiceReload: api.CodeUnsupported, api.OpServiceEnable: api.CodeUnsupported,
		api.OpServiceInstall: api.CodeConflict} {
		if err := w.As("alice", op, api.NameParams{Name: "web"}, nil); world.Code(err) != code {
			t.Errorf("%s of an adopted container: %v", op, err)
		}
	}
	no := false
	if err := w.As("alice", api.OpServiceUninstall, api.ServiceUninstallParams{Name: "web", Restart: &no}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("uninstall of an adopted container: %v", err)
	}
	if err := w.As("alice", api.OpServiceAdopt, p, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("adopted twice: %v", err)
	}
	// delete releases the container: it stays as it is
	w.Must("alice", api.OpServiceDelete, api.NameParams{Name: "web"}, nil)
	if c, ok := e.ContainerByName("web"); !ok || c.Status != "running" {
		t.Fatalf("delete touched the container: %+v", c)
	}
}

// An adopted container's service starts, stops and restarts it through
// plans whose steps expect its ID; a plan that expects another ID is
// refused whole (what it did before is undone); a start the engine
// refuses rolls the plan back.
func TestDockerLifecycle(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	st := dockerState()
	st.Containers = append(st.Containers, fakedocker.Container{ID: fakedocker.ID("job"), Name: "job", Image: "busybox:1", Status: "exited", RestartPolicy: "no"})
	e := w.StartDocker(st, fakedocker.Options{})
	adoptContainer(t, w, "web")
	adoptContainer(t, w, "job")
	var web, job api.ServiceShowResult
	w.Must("alice", api.OpServiceShow, api.NameParams{Name: "web"}, &web)
	w.Must("alice", api.OpServiceShow, api.NameParams{Name: "job"}, &job)
	if web.ID == "" || job.ID == "" || web.ID == job.ID {
		t.Fatalf("adopted services need their own stable IDs: %q %q", web.ID, job.ID)
	}
	var info api.ServiceInfo
	w.Must("alice", api.OpServiceStatus, api.NameParams{Name: "job"}, &info)
	if info.Desired.State != "stopped" || info.Phase != "stopped" {
		t.Fatalf("adopted exited container: %+v", info)
	}
	w.Must("alice", api.OpServiceStop, api.NameParams{Name: "web"}, nil)
	if containerStatus(w, "web") != "exited" {
		t.Fatalf("stop: %s", containerStatus(w, "web"))
	}
	if err := w.As("alice", api.OpServiceStop, api.NameParams{Name: "web"}, nil); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("stop of a stopped container: %v", err)
	}
	w.Must("alice", api.OpServiceStart, api.NameParams{Name: "web"}, nil)
	w.Must("alice", api.OpServiceRestart, api.NameParams{Name: "web"}, nil)
	w.Must("alice", api.OpServiceStatus, api.NameParams{Name: "web"}, &info)
	if containerStatus(w, "web") != "running" || info.Desired.State != "running" {
		t.Fatalf("start, restart: %s %+v", containerStatus(w, "web"), info.Desired)
	}

	// one plan: start job, then stop web expecting another container
	key := "ctl:docker-expect"
	plan := api.Plan{RequestID: "req-" + key, Key: key, Subject: "docker", Steps: []api.Step{
		{Intent: api.IntentServiceStart, Target: "job", Expect: fakedocker.ID("job")},
		{Intent: api.IntentServiceStop, Target: "web", Expect: fakedocker.ID("other")}}}
	if err := w.Daemon(api.OpPlanApply, plan, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("a plan expecting another container: %v", err)
	}
	if containerStatus(w, "job") != "exited" || containerStatus(w, "web") != "running" {
		t.Fatalf("the refused plan left job %s, web %s", containerStatus(w, "job"), containerStatus(w, "web"))
	}
	plan.Key, plan.RequestID, plan.Steps[1].Expect = key+"-2", "req-"+key+"-2", ""
	if err := w.Daemon(api.OpPlanApply, plan, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("a plan expecting no container: %v", err)
	}

	// the engine refuses the start: the plan rolls back
	w.Must("alice", api.OpServiceStop, api.NameParams{Name: "web"}, nil)
	c, _ := e.ContainerByName("web")
	c.FailStart = "driver failed programming external connectivity"
	e.Set(c)
	if err := w.As("alice", api.OpServiceStart, api.NameParams{Name: "web"}, nil); err == nil || !strings.Contains(err.Error(), "err.detail.docker.engine") {
		t.Fatalf("refused start: %v", err)
	}
	w.Must("alice", api.OpServiceStatus, api.NameParams{Name: "web"}, &info)
	if containerStatus(w, "web") != "exited" || info.Desired.State != "stopped" {
		t.Fatalf("refused start left %s, desired %+v", containerStatus(w, "web"), info.Desired)
	}
}

// Drift of an adopted container: stopped outside airctl is a start an
// admin may apply (policy apply); a restart policy changed outside
// airctl is reported; a container recreated under the same name is
// identity drift, its service acts on nothing until it is adopted again,
// which binds the new ID.
func TestDockerDrift(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	e := w.StartDocker(dockerState(), fakedocker.Options{})
	adoptContainer(t, w, "web")
	w.Must("alice", api.OpServiceDesiredStateSet, api.ServiceSetDesiredParams{Name: "web", Desired: api.DesiredState{State: "running", Policy: "apply"}}, nil)
	c, _ := e.ContainerByName("web")
	c.Status, c.Health = "exited", ""
	e.Set(c)
	var plan api.PlanResult
	w.Must("alice", api.OpReconcilePlan, api.ReconcilePlanParams{Services: []string{"web"}}, &plan)
	if plan.Executable != 1 || plan.Services[0].Drift[0].Action != "start" || plan.Services[0].Drift[0].Permit != "apply" {
		t.Fatalf("stopped outside airctl: %+v", plan)
	}
	w.Must("alice", api.OpReconcileApply, api.ReconcileApplyParams{PlanID: plan.ID}, nil)
	if containerStatus(w, "web") != "running" {
		t.Fatalf("apply left the container %s", containerStatus(w, "web"))
	}
	c, _ = e.ContainerByName("web")
	c.RestartPolicy = "always"
	e.Set(c)
	if d := drift(t, w, "web"); len(d) != 1 || d[0].Field != "restart_policy" || d[0].Expected != "unless-stopped" || d[0].Actual != "always" || d[0].Action != "investigate" {
		t.Fatalf("restart policy: %+v", d)
	}
	c.RestartPolicy = "unless-stopped"
	e.Set(c)
	n := e.Recreate("web", "web2")
	d := drift(t, w, "web")
	if len(d) != 1 || d[0].Field != "container.id" || d[0].Risk != "high" || !strings.Contains(d[0].Actual, n.ID[:12]) {
		t.Fatalf("recreated: %+v", d)
	}
	if err := w.As("alice", api.OpServiceStop, api.NameParams{Name: "web"}, nil); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("stop of a replaced container: %v", err)
	}
	if containerStatus(w, "web") != "running" {
		t.Fatal("the replacement was stopped")
	}
	res := adoptContainer(t, w, "web")
	if res.Spec.Runtime.Docker.ID != n.ID || res.Spec.Desired.Policy != "apply" {
		t.Fatalf("adopted again: %+v", res.Spec)
	}
	if d := drift(t, w, "web"); len(d) != 0 {
		t.Fatalf("after adopting again: %+v", d)
	}
}

// The monitor reads a registered container's mounts from the engine: a
// bind mount outside the root is an external dependency of its service;
// the health check follows the container's state.
func TestDockerMonitor(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.App.Scheduler.Monitor.Sleep = func(context.Context, time.Duration) error { return nil }
	w.StartDocker(dockerState(), fakedocker.Options{})
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "web",
		Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "web"}}}, nil)
	scan(t, w)
	if !slices.ContainsFunc(findings(t, w, true), func(f api.MonitorFinding) bool {
		return f.Kind == "external_dep" && strings.Contains(f.Detail, "/srv/web-data") && strings.Contains(f.Detail, "runtime.mount")
	}) {
		t.Fatalf("container mount not attributed: %+v", findings(t, w, true))
	}
	var r api.MonitorCheckResult
	w.Must("alice", api.OpServiceMonitorCheck, api.MonitorCheckParams{Name: "web"}, &r)
	if r.Status == "fail" {
		t.Fatalf("healthy container: %+v", r)
	}
	c, _ := w.Docker.ContainerByName("web")
	c.Status, c.Health = "exited", ""
	w.Docker.Set(c)
	w.Must("alice", api.OpServiceMonitorCheck, api.MonitorCheckParams{Name: "web"}, &r)
	if r.Status != "fail" {
		t.Fatalf("exited container: %+v", r)
	}
}
