//go:build harness

package acceptance

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

// The harness has no Docker: docker.service is a unit the tests write
// whose ExecStart is airctl-fakedocker serving the configured socket
// (runtimes.docker.socket) from a state file; extra arguments (--deny,
// --api/--min) come from an environment file.
const (
	dockerSocketDir = "/run/airctl-docker"
	dockerSocket    = dockerSocketDir + "/docker.sock"
	dockerUnitFile  = "/etc/systemd/system/docker.service"
	dockerStateFile = "/etc/airctl-test/docker-state.json"
	dockerEnvFile   = "/etc/airctl-test/fakedocker.env"
	fakeDocker      = "/usr/local/sbin/airctl-fakedocker"
)

// dockerUp installs docker.service (stopped) with a state of one
// healthy container "webapp"; dockerArgs sets fakedocker's extra
// arguments for its next start.
func dockerUp(t *testing.T) {
	t.Helper()
	at := time.Unix(1796112000, 0)
	st := fakedocker.State{Containers: []fakedocker.Container{{ID: fakedocker.ID("webapp"), Name: "webapp", Image: "webapp:1", ImageID: "sha256:" + strings.Repeat("c", 64),
		Status: "running", Health: "healthy", RestartPolicy: "always", Memory: 128 << 20,
		Mounts: []fakedocker.Mount{{Type: "bind", Source: "/srv/webapp", Destination: "/data", RW: true}},
		Logs:   []fakedocker.LogEntry{{At: at, Text: "listening"}, {At: at.Add(time.Second), Text: "password=hunter2"}}}},
		Images:   []fakedocker.Image{{ID: "sha256:" + strings.Repeat("c", 64), Tags: []string{"webapp:1"}, Size: 1 << 20, Created: 1796000000}},
		Registry: []fakedocker.Image{{ID: "sha256:" + strings.Repeat("d", 64), Tags: []string{"registry.example.org/app:2"}, Size: 2 << 20, Created: 1796100000}}}
	b, _ := json.Marshal(st)
	must("mkdir", "-p", "/etc/airctl-test")
	if err := os.WriteFile(dockerStateFile, b, 0o644); err != nil {
		t.Fatal(err)
	}
	dockerArgs(t, "")
	unit := "[Unit]\nDescription=fake Docker engine (airctl harness)\n[Service]\nEnvironmentFile=-" + dockerEnvFile +
		"\nExecStart=" + fakeDocker + " --socket " + dockerSocket + " --state " + dockerStateFile + " $FAKEDOCKER_ARGS\n"
	if err := os.WriteFile(dockerUnitFile, []byte(unit), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := units(t).DaemonReload(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func dockerArgs(t *testing.T, args string) {
	t.Helper()
	if err := os.WriteFile(dockerEnvFile, []byte("FAKEDOCKER_ARGS="+args+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// dockerDown stops and removes docker.service: Docker is not installed
// again.
func dockerDown(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	_, _ = units(t).Stop(ctx, "docker.service")
	_ = os.Remove(dockerUnitFile)
	_ = units(t).DaemonReload(ctx)
}

// dockerReady installs docker.service with its state (dockerUp), starts
// it afresh and waits until the runtime is ready.
func dockerReady(t *testing.T) {
	t.Helper()
	dockerUp(t)
	if _, err := units(t).Restart(context.Background(), "docker.service"); err != nil {
		t.Fatal(err)
	}
	var st api.RuntimeStatus
	waitOr(t, "docker ready", func() bool { st = dockerRuntime(t); return st.State == "ready" },
		func() string { return st.State + ": " + st.Reason.Key })
}

// serviceInfo is a service's status as adm1 sees it.
func serviceInfo(t *testing.T, name string) api.ServiceInfo {
	t.Helper()
	return decode[api.ServiceInfo](t, ok(t, "adm1", "service", "status", name))
}

func dockerRuntime(t *testing.T) api.RuntimeStatus {
	t.Helper()
	return decode[api.RuntimeListResult](t, ok(t, "bob", "runtime", "list")).Runtimes["docker"]
}

// D-1: the four states of the Docker runtime on a real systemd: no unit
// and no socket, a stopped unit, an engine that refuses airctl or is too
// old, a ready engine; an admin starts a stopped engine through a plan.
// D-2: a container registered as a service is observed: status, logs
// (redacted), sample, inventory; every action refused.
func TestD_DockerRuntime(t *testing.T) {
	defer dockerDown(t)
	if st := dockerRuntime(t); st.State != "not_installed" || st.Endpoint != dockerSocket {
		t.Fatalf("no docker: %+v", st)
	}
	dockerUp(t)
	if st := dockerRuntime(t); st.State != "stopped" || st.Reason.Key != "err.detail.docker.unit_state" {
		t.Fatalf("stopped docker: %+v", st)
	}
	deny(t, api.CodeDenied, "bob", "runtime", "start", "docker", "--yes")
	ok(t, "adm1", "runtime", "start", "docker", "--yes")
	if st := dockerRuntime(t); st.State != "ready" || !strings.Contains(st.Version, "29.1.0") {
		t.Fatalf("started docker: %+v", st)
	}
	deny(t, api.CodeConflict, "adm1", "runtime", "start", "docker", "--yes")
	inv := decode[api.DockerInventory](t, ok(t, "adm1", "runtime", "docker", "inventory"))
	if len(inv.Images) != 1 || inv.Images[0].Tags[0] != "webapp:1" {
		t.Fatalf("inventory: %+v", inv)
	}

	ok(t, "adm1", "service", "register", "dwebapp", "--container", "webapp", "--yes")
	defer q("service", "delete", "dwebapp")
	info := decode[api.ServiceInfo](t, ok(t, "bob", "service", "status", "dwebapp"))
	if info.Runtime != "docker" || info.Ref.Docker == nil || info.Ref.Docker.ID != fakedocker.ID("webapp") || info.Phase != "running" ||
		info.Native == nil || info.Native.Docker == nil || info.Native.Docker.Restart != "always" {
		t.Fatalf("status: %+v", info)
	}
	deny(t, api.CodeConflict, "adm1", "service", "stop", "dwebapp", "--yes")
	logs := decode[api.LogsResult](t, ok(t, "bob", "service", "logs", "dwebapp"))
	if len(logs.Lines) != 2 || logs.Lines[0].Text != "listening" || strings.Contains(logs.Lines[1].Text, "hunter2") {
		t.Fatalf("logs: %+v", logs)
	}
	s := decode[api.Sample](t, ok(t, "bob", "service", "stats", "dwebapp"))
	if s.MemBytes <= 0 || s.MemLimit != 128<<20 {
		t.Fatalf("sample: %+v", s)
	}

	// an engine that refuses airctl, then one older than airctl needs
	ctx := context.Background()
	dockerArgs(t, "--deny")
	if _, err := units(t).Restart(ctx, "docker.service"); err != nil {
		t.Fatal(err)
	}
	var st api.RuntimeStatus
	waitOr(t, "docker unreachable (denied)", func() bool {
		st = dockerRuntime(t)
		return st.State == "unreachable" && st.Reason.Key == "err.detail.docker.unreachable" && strings.Contains(st.Reason.Args["detail"], "authorization")
	},
		func() string { return st.State + ": " + st.Reason.Key })
	dockerArgs(t, "--api 1.40 --min 1.24")
	if _, err := units(t).Restart(ctx, "docker.service"); err != nil {
		t.Fatal(err)
	}
	waitOr(t, "docker unreachable (old)", func() bool {
		st = dockerRuntime(t)
		return st.State == "unreachable" && st.Reason.Key == "err.detail.docker.unreachable" && strings.Contains(st.Reason.Args["detail"], "older than")
	},
		func() string { return st.State + ": " + st.Reason.Key })
	dockerArgs(t, "")
	if _, err := units(t).Restart(ctx, "docker.service"); err != nil {
		t.Fatal(err)
	}
	waitOr(t, "docker ready again", func() bool { st = dockerRuntime(t); return st.State == "ready" },
		func() string { return st.State + ": " + st.Reason.Key })
}

// D-3: a container adopted as a service (a dry run that records
// nothing, then the adoption) is stopped and started through plans whose
// steps expect its ID; its logs are read; reload is unsupported.
func TestD_DockerAdopt(t *testing.T) {
	defer dockerDown(t)
	dockerReady(t)
	adopt := []string{"service", "adopt", "--container", "webapp", "--name", "dkadopt"}
	dry := decode[api.ServiceAdoptResult](t, ok(t, "adm1", append(adopt, "--dry-run")...))
	if d := dry.Spec.Runtime.Docker; d == nil || d.ID != fakedocker.ID("webapp") || d.Restart != "always" || dry.Spec.Desired.State != "running" {
		t.Fatalf("dry run: %+v", dry)
	}
	deny(t, api.CodeNotFound, "adm1", "service", "status", "dkadopt")
	deny(t, api.CodeDenied, "bob", append(adopt, "--yes")...)
	ok(t, "adm1", append(adopt, "--yes")...)
	defer q("service", "delete", "dkadopt")
	if info := serviceInfo(t, "dkadopt"); info.Origin != "adopted" || info.Runtime != "docker" || info.Phase != "running" {
		t.Fatalf("adopted: %+v", info)
	}
	ok(t, "adm1", "service", "stop", "dkadopt", "--yes")
	if info := serviceInfo(t, "dkadopt"); info.Phase != "stopped" || info.Desired.State != "stopped" {
		t.Fatalf("stopped: %+v", info)
	}
	ok(t, "adm1", "service", "start", "dkadopt", "--yes")
	if info := serviceInfo(t, "dkadopt"); info.Phase != "running" || info.Desired.State != "running" {
		t.Fatalf("started: %+v", info)
	}
	deny(t, api.CodeUnsupported, "adm1", "service", "reload", "dkadopt", "--yes")
	logs := decode[api.LogsResult](t, ok(t, "bob", "service", "logs", "dkadopt"))
	if len(logs.Lines) != 2 || strings.Contains(logs.Lines[1].Text, "hunter2") {
		t.Fatalf("logs: %+v", logs)
	}
}

// The Docker extensions on the real CLI and daemon (fakedocker engine):
// an image pull is a long task with a receipt; a managed container is
// created from the pulled image (its bind directory made under the
// service directory), paused and resumed, exported, protected from the
// remove extension and removed by its uninstall.
func TestD_DockerExtensions(t *testing.T) {
	defer dockerDown(t)
	dockerReady(t)
	pull := []string{"runtime", "ext", "docker", "image", "pull", "--params", `{"image":"registry.example.org/app:2"}`, "--yes"}
	deny(t, api.CodeDenied, "bob", pull...)
	rc := decode[api.OpResult](t, ok(t, "adm1", pull...))
	var task api.ExtTaskResult
	waitOr(t, "image pull", func() bool {
		task = decode[api.ExtTaskResult](t, ok(t, "adm1", "runtime", "ext", "task", rc.OpID))
		return task.State != api.TaskRunning
	}, func() string { return task.State })
	if task.State != api.TaskDone {
		t.Fatalf("pull: %+v", task)
	}

	ok(t, "adm1", "service", "create", "dkman", "--runtime", "docker", "--image", "registry.example.org/app:2",
		"--publish", "8090:80", "--mount", "bind:data:/data", "--mount", "volume:dkman-vol:/vol", "--yes")
	defer q("service", "delete", "dkman")
	ok(t, "adm1", "service", "install", "dkman", "--yes")
	defer q("service", "uninstall", "dkman")
	if info := serviceInfo(t, "dkman"); info.Origin != "managed" || !info.Installed || info.Phase != "running" {
		t.Fatalf("installed: %+v", info)
	}
	if !exists(root + "/services/dkman/data") {
		t.Fatal("no bind directory")
	}
	exp := decode[api.ServiceExportResult](t, ok(t, "bob", "service", "export", "dkman"))
	if !strings.Contains(exp.Run, "registry.example.org/app:2") || !strings.Contains(exp.Compose, "services:") {
		t.Fatalf("export: %+v", exp)
	}
	deny(t, api.CodeConflict, "adm1", "service", "ext", "docker", "remove", "dkman", "--yes")
	deny(t, api.CodeDenied, "bob", "service", "ext", "docker", "pause", "dkman", "--yes")
	ok(t, "adm1", "service", "ext", "docker", "pause", "dkman", "--yes")
	if c := serviceInfo(t, "dkman").Capabilities; c == nil || !c.Ext["unpause"].OK {
		t.Fatalf("paused: %+v", c)
	}
	ok(t, "adm1", "service", "ext", "docker", "unpause", "dkman", "--yes")
	decode[api.ExtTopResult](t, ok(t, "bob", "service", "ext", "docker", "top", "dkman"))
	ok(t, "adm1", "service", "uninstall", "dkman", "--yes")
	if info := serviceInfo(t, "dkman"); info.Installed {
		t.Fatalf("uninstalled: %+v", info)
	}
}
