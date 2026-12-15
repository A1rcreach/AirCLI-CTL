package world

import (
	"context"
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

func dockerStatus(t *testing.T, w *World) api.RuntimeStatus {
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
	w := New(t)
	if st := dockerStatus(t, w); st.State != "not_installed" || st.Endpoint != w.DockerSocket {
		t.Fatalf("no engine: %+v", st)
	}
	if err := w.As("alice", api.OpRuntimeDockerInventory, api.Empty{}, nil); Code(err) != api.CodeUnsupported {
		t.Fatalf("inventory without an engine: %v", err)
	}
	if err := w.As("alice", api.OpRuntimeStart, api.RuntimeStartParams{Runtime: "docker"}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("start of an engine that is not installed: %v", err)
	}
	_ = w.Files.WriteFile("/etc/systemd/system/docker.service", []byte("[Service]\nExecStart=/usr/bin/dockerd\n"), 0o644, 0, 0)
	if st := dockerStatus(t, w); st.State != "stopped" || !strings.Contains(st.Reason, "docker.service is inactive") {
		t.Fatalf("installed engine, unit inactive: %+v", st)
	}
	if err := w.As("bob", api.OpRuntimeStart, api.RuntimeStartParams{Runtime: "docker"}, nil); Code(err) != api.CodeDenied {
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
	if err := w.As("alice", api.OpRuntimeStart, api.RuntimeStartParams{Runtime: "docker"}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("start of a ready engine: %v", err)
	}
	var inv api.DockerInventory
	w.Must("alice", api.OpRuntimeDockerInventory, api.Empty{}, &inv)
	if len(inv.Images) != 1 || inv.Images[0].Tags[0] != "nginx:1.27" || len(inv.Networks) != 1 || inv.Volumes[0].Name != "data" {
		t.Fatalf("inventory: %+v", inv)
	}
	if err := w.As("bob", api.OpRuntimeDockerInventory, api.Empty{}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("non-admin inventory: %v", err)
	}
}

// An engine that refuses airctl (an authorization plugin) or is older
// than the API airctl needs is unreachable, with the engine's reason.
func TestDockerRuntimeUnreachable(t *testing.T) {
	w := New(t)
	e := w.StartDocker(dockerState(), fakedocker.Options{Deny: true})
	if st := dockerStatus(t, w); st.State != "unreachable" || !strings.Contains(st.Reason, "authorization") {
		t.Fatalf("denied: %+v", st)
	}
	_ = e.Close()
	w.StartDocker(dockerState(), fakedocker.Options{APIVersion: "1.40", MinAPIVersion: "1.24"})
	if st := dockerStatus(t, w); st.State != "unreachable" || !strings.Contains(st.Reason, "older than") {
		t.Fatalf("old engine: %+v", st)
	}
}

// A container is registered as a service by name: the CTL service
// resolves its ID from the candidates; the service is observed only
// (every action unsupported), with its logs (redacted), a sample, and
// drift that only asks for an investigation.
func TestDockerServiceObserved(t *testing.T) {
	w := New(t)
	e := w.StartDocker(dockerState(), fakedocker.Options{})
	var cands api.CandidatesResult
	w.Must("alice", api.OpServiceCandidates, api.Empty{}, &cands)
	if !slices.ContainsFunc(cands.Candidates, func(c api.Candidate) bool {
		return c.Ref.Docker != nil && c.Ref.Docker.Name == "web" && c.Ref.Docker.ID == fakedocker.ID("web")
	}) {
		t.Fatalf("candidates: %+v", cands)
	}
	reg := api.ServiceRegisterParams{Name: "web", Kind: "container", Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "web"}}}
	bad := reg
	bad.Run = api.RunIdentity{User: "ops", Group: "ops"}
	if err := w.As("alice", api.OpServiceRegister, bad, nil); Code(err) != api.CodeInvalid {
		t.Fatalf("container with a run identity: %v", err)
	}
	missing := reg
	missing.Name, missing.Ref.Docker = "ghost", &api.DockerRef{Name: "ghost"}
	if err := w.As("alice", api.OpServiceRegister, missing, nil); Code(err) != api.CodeNotFound {
		t.Fatalf("unknown container: %v", err)
	}
	w.Must("alice", api.OpServiceRegister, reg, nil)
	if err := w.As("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "web2", Kind: "container", Ref: reg.Ref}, nil); Code(err) != api.CodeConflict {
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
	for _, op := range []string{"start", "stop", "restart", "reload", "enable", "disable"} {
		if c := info.Capabilities.Ops[op]; c.OK || c.Reason == "" {
			t.Fatalf("%s of an observed container: %+v", op, c)
		}
	}
	if err := w.As("alice", api.OpServiceStop, api.NameParams{Name: "web"}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("stop of an observed container: %v", err)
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
	if len(plan.Services) != 1 || len(plan.Services[0].Drift) != 1 || plan.Services[0].Drift[0].Action != "investigate" || plan.Executable != 0 {
		t.Fatalf("exited container: %+v", plan)
	}
	e.Remove(fakedocker.ID("web"))
	w.Must("alice", api.OpReconcilePlan, api.ReconcilePlanParams{Services: []string{"web"}}, &plan)
	if len(plan.Services) != 1 || plan.Services[0].Drift[0].Actual != "absent" || plan.Services[0].Drift[0].Risk != "high" {
		t.Fatalf("removed container: %+v", plan)
	}
}

// The monitor reads a registered container's mounts from the engine: a
// bind mount outside the root is an external dependency of its service;
// the health check follows the container's state.
func TestDockerMonitor(t *testing.T) {
	w := New(t)
	w.App.Scheduler.Monitor.Sleep = func(context.Context, time.Duration) error { return nil }
	w.StartDocker(dockerState(), fakedocker.Options{})
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "web", Kind: "container",
		Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "web"}}}, nil)
	scan(t, w)
	if !slices.ContainsFunc(findings(t, w, true), func(f api.MonitorFinding) bool {
		return f.Kind == "external_dep" && strings.Contains(f.Detail, "/srv/web-data") && strings.Contains(f.Detail, "container")
	}) {
		t.Fatalf("container mount not attributed: %+v", findings(t, w, true))
	}
	var r api.MonitorCheckResult
	w.Must("alice", api.OpMonitorCheck, api.MonitorCheckParams{Name: "web"}, &r)
	if r.Status == "fail" {
		t.Fatalf("healthy container: %+v", r)
	}
	c, _ := w.Docker.ContainerByName("web")
	c.Status, c.Health = "exited", ""
	w.Docker.Set(c)
	w.Must("alice", api.OpMonitorCheck, api.MonitorCheckParams{Name: "web"}, &r)
	if r.Status != "fail" {
		t.Fatalf("exited container: %+v", r)
	}
}
