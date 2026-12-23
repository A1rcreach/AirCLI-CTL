package e2e_test

import (
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wait"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/docker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

// The operation contract declares the extensions, the backend implements
// them by name: each backend's object extensions (docker) are
// exactly the contract's service-scope extensions of its runtime.
func TestExtensionsMatchBackend(t *testing.T) {
	t.Parallel()
	for runtime, backend := range map[string][]string{"docker": append(slices.Clone(docker.ObjectExtensions), docker.ComposeExtensions...)} {
		var want []string
		for _, d := range api.Extensions {
			if d.Runtime == runtime && d.Scope == api.ExtScopeService {
				want = append(want, d.Name)
			}
		}
		got := slices.Clone(backend)
		sort.Strings(want)
		sort.Strings(got)
		if !slices.Equal(got, want) {
			t.Fatalf("%s: backend %v, contract %v", runtime, got, want)
		}
	}
}

// The extensions of an adopted container: reads are role reads (top,
// the redacted log export); pause and unpause are reversible steps;
// remove is final, alone in its plan, and binds the record to the
// container that is no longer there (its volumes stay); a registered
// container's extensions writes are refused, its reads stay.
func TestDockerExtensions(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	st := dockerState()
	st.Containers = append(st.Containers, fakedocker.Container{ID: fakedocker.ID("seen"), Name: "seen", Image: "nginx:1.27", Status: "running", RestartPolicy: "no"})
	w.StartDocker(st, fakedocker.Options{})
	adoptContainer(t, w, "web")

	var top api.ExtTopResult
	w.Must("bob", "service.ext.docker.top", api.ExtServiceParams{Name: "web"}, &top)
	var logs api.ExtLogsExportResult
	w.Must("bob", "service.ext.docker.logs.export", api.ExtServiceParams{Name: "web"}, &logs)
	if b, _ := json.Marshal(logs); strings.Contains(string(b), "hunter2") || !strings.Contains(logs.Text, "ready") {
		t.Fatalf("log export: %s", b)
	}
	if err := w.As("bob", "service.ext.docker.pause", api.ExtServiceParams{Name: "web"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob pauses: %v", err)
	}
	w.Must("alice", "service.ext.docker.pause", api.ExtServiceParams{Name: "web"}, nil)
	if s := containerStatus(w, "web"); s != "paused" {
		t.Fatalf("paused: %s", s)
	}
	w.Must("alice", "service.ext.docker.unpause", api.ExtServiceParams{Name: "web"}, nil)
	if s := containerStatus(w, "web"); s != "running" {
		t.Fatalf("unpaused: %s", s)
	}
	var show api.ServiceShowResult
	w.Must("alice", api.OpServiceShow, api.NameParams{Name: "web"}, &show)
	if caps := show.Info.Capabilities; caps == nil || caps.Ext[api.ExtDockerCreate].OK || caps.Ext[api.ExtDockerCreate].Reason.Key != "" || !caps.Ext[api.ExtDockerPause].OK || len(caps.Panels) == 0 {
		t.Fatalf("capabilities: %+v", caps)
	}

	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "seen", Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "seen"}}}, nil)
	if err := w.As("alice", "service.ext.docker.pause", api.ExtServiceParams{Name: "seen"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("pause of a registration: %v", err)
	}
	w.Must("alice", "service.ext.docker.top", api.ExtServiceParams{Name: "seen"}, &top)

	w.Must("alice", "service.ext.docker.remove", api.ExtRemoveParams{Name: "web", Force: true}, nil)
	if _, ok := w.Docker.ContainerByName("web"); ok {
		t.Fatal("web not removed")
	}
	w.Must("alice", api.OpServiceShow, api.NameParams{Name: "web"}, &show)
	if d := show.Spec.Runtime.Docker; d == nil || d.ID != "" {
		t.Fatalf("the record still names the removed container: %+v", d)
	}
	if !slices.ContainsFunc(w.Docker.State().Volumes, func(v fakedocker.Volume) bool { return v.Name == "data" }) {
		t.Fatal("remove dropped a named volume")
	}
	if err := w.As("alice", "service.ext.docker.pause", api.ExtServiceParams{Name: "web"}, nil); err == nil {
		t.Fatal("pause of a removed container")
	}
}

// A managed container: created with its contract, installed (registered,
// its bind directory made, created from its image with airctl's label,
// started) and bound to the container; exported as docker run and
// compose; removed only by its uninstall (the extension is refused),
// which keeps the record, and installed again.
func TestDockerManaged(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.StartDocker(dockerState(), fakedocker.Options{})
	spec := api.ServiceSpec{Name: "site", Runtime: api.RuntimeSpec{Kind: "docker", Docker: &api.DockerSpec{
		Image: "nginx:1.27", Env: map[string]string{"MODE": "prod"},
		Ports:  []api.DockerPortSpec{{Container: 80, Host: 8081}},
		Mounts: []api.DockerMountSpec{{Type: "bind", Source: "html", Target: "/usr/share/nginx/html", ReadOnly: true}, {Type: "volume", Source: "data", Target: "/data"}}}},
		Desired: api.DesiredState{State: "running"}}
	bad := spec
	bad.Runtime.Docker = &api.DockerSpec{Image: "nginx:1.27", Env: map[string]string{"API_TOKEN": "x"}}
	if err := w.As("alice", api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: bad}, nil); world.Code(err) != api.CodeSafetyCheck {
		t.Fatalf("a secret in the environment: %v", err)
	}
	w.Must("alice", api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: spec}, nil)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "site"}, nil)
	c, ok := w.Docker.ContainerByName("site")
	if !ok || c.Labels["airctl.service"] != "site" || c.Status != "running" || !slices.Contains(c.Env, "MODE=prod") {
		t.Fatalf("created container: %+v", c)
	}
	if ok, _ := w.Files.Exists(world.Root + "/services/site/html"); !ok {
		t.Fatal("no bind directory")
	}
	var show api.ServiceShowResult
	w.Must("alice", api.OpServiceShow, api.NameParams{Name: "site"}, &show)
	if d := show.Spec.Runtime.Docker; d.ID != c.ID || !show.Info.Installed {
		t.Fatalf("the record is not bound to its container: %+v %+v", d, show.Info)
	}
	if d := drift(t, w, "site"); len(d) != 0 {
		t.Fatalf("drift of a fresh install: %+v", d)
	}
	if err := w.As("alice", api.OpServiceInstall, api.NameParams{Name: "site"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("install of an installed container: %v", err)
	}
	if err := w.As("alice", "service.ext.docker.remove", api.ExtRemoveParams{Name: "site"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("remove of a managed container: %v", err)
	}
	var exp api.ServiceExportResult
	w.Must("bob", api.OpServiceExport, api.NameParams{Name: "site"}, &exp)
	if !strings.HasPrefix(exp.Run, "docker run -d --name site --restart unless-stopped") || !strings.Contains(exp.Run, "-p 8081:80/tcp") ||
		!strings.Contains(exp.Run, "source="+world.Root+"/services/site/html") || !strings.Contains(exp.Compose, "image: \"nginx:1.27\"") {
		t.Fatalf("export:\n%s\n%s", exp.Run, exp.Compose)
	}
	w.Must("alice", api.OpServiceUninstall, api.ServiceUninstallParams{Name: "site"}, nil)
	if _, ok := w.Docker.ContainerByName("site"); ok {
		t.Fatal("uninstall left the container")
	}
	w.Must("alice", api.OpServiceShow, api.NameParams{Name: "site"}, &show)
	if show.Spec.Runtime.Docker.ID != "" || show.Info.Installed {
		t.Fatalf("after uninstall: %+v %+v", show.Spec.Runtime.Docker, show.Info)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "site"}, nil)
	if c2, ok := w.Docker.ContainerByName("site"); !ok || c2.ID == c.ID {
		t.Fatalf("installed again: %+v", c2)
	}

	// an image that is not there: the install rolls back (no container,
	// the record unchanged)
	spec.Name, spec.Runtime.Docker.Image, spec.Runtime.Docker.Ports = "other", "nginx:9", nil
	w.Must("alice", api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: spec}, nil)
	if err := w.As("alice", api.OpServiceInstall, api.NameParams{Name: "other"}, nil); err == nil {
		t.Fatal("install without its image")
	}
	w.Must("alice", api.OpServiceShow, api.NameParams{Name: "other"}, &show)
	if _, ok := w.Docker.ContainerByName("other"); ok || show.Info.Installed {
		t.Fatalf("a failed install left %+v", show.Info)
	}
}

// waitTask waits for a long extension task to end.
func waitTask(t *testing.T, w *world.World, op string) api.ExtTaskResult {
	t.Helper()
	var r api.ExtTaskResult
	wait.EventuallyWithin(t, "ext task ended", 10*time.Second, func() bool {
		w.Must("alice", api.OpRuntimeExtTask, api.ExtTaskParams{OpID: op}, &r)
		return r.State != api.TaskRunning
	})
	return r
}

// An image pull is a long task, receipt first: its registry credential
// is a secret the host agent opens only for the pull; a wrong one fails the
// task with the registry's answer; image tag and remove are plan steps.
func TestDockerImagePull(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	st := dockerState()
	st.Registry = []fakedocker.Image{{ID: "sha256:" + strings.Repeat("c", 64), Tags: []string{"registry.example.org/app:2"}, Size: 2 << 20, Created: 1796100000}}
	st.RegistryAuth = "puller:s3cret"
	w.StartDocker(st, fakedocker.Options{})
	w.Must("alice", api.OpSecretSet, api.SecretSetParams{Name: "registry", Value: []byte("puller:wrong")}, nil)
	pull := api.ExtImagePullParams{Image: "registry.example.org/app:2", Auth: "secret://registry"}
	if err := w.As("bob", "runtime.ext.docker.image.pull", pull, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob pulls: %v", err)
	}
	var rc api.OpResult
	w.Must("alice", "runtime.ext.docker.image.pull", pull, &rc)
	if r := waitTask(t, w, rc.OpID); r.State != api.TaskFailed || !strings.Contains(r.Error, "unauthorized") {
		t.Fatalf("a pull with a wrong credential: %+v", r)
	}
	w.Must("alice", api.OpSecretRotate, api.SecretSetParams{Name: "registry", Value: []byte("puller:s3cret")}, nil)
	w.Must("alice", "runtime.ext.docker.image.pull", pull, &rc)
	r := waitTask(t, w, rc.OpID)
	if r.State != api.TaskDone || slices.ContainsFunc(r.Log, func(l string) bool { return strings.Contains(l, "s3cret") }) {
		t.Fatalf("pull: %+v", r)
	}
	var df api.ExtDFResult
	w.Must("alice", "runtime.ext.docker.df", api.Empty{}, &df)
	w.Must("alice", "runtime.ext.docker.image.tag", api.ExtImageTagParams{Image: "registry.example.org/app:2", Tag: "app:stable"}, nil)
	w.Must("alice", "runtime.ext.docker.image.remove", api.ExtImageRemoveParams{Image: "app:stable"}, nil)
	if slices.ContainsFunc(w.Docker.State().Images, func(i fakedocker.Image) bool { return slices.Contains(i.Tags, "app:stable") }) {
		t.Fatal("tag not removed")
	}
}

// Every extension operation the contract generates is ModeAuthorized.
// DangerHigh selects held confirmation; it does not mark the operation
// ExplicitOnly. A service-scope extension write, including purge, remains
// in the registered-service family and may be granted by prefix wildcard.
// A plan holding a final extension beside another step is refused.
func TestExtensionClasses(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	metas := map[string]api.OpMeta{}
	for op, d := range w.CTL.Dispatcher.Ops {
		metas[string(op)] = d.Meta
	}
	n := 0
	for _, d := range api.Extensions {
		def, ok := w.CTL.Dispatcher.Ops[d.Op()]
		if d.PlanOnly {
			if ok {
				t.Errorf("%s is plan-only but has an operation", d.Op())
			}
			continue
		}
		n++
		confirm := api.ConfirmNone
		switch {
		case d.Write() && d.Danger == api.DangerHigh:
			confirm = api.ConfirmCritical
		case d.Write():
			confirm = api.ConfirmStandard
		}
		if !ok || def.Meta.Mode != api.ModeAuthorized || def.Meta.ExplicitOnly || def.Confirm != confirm {
			t.Errorf("%s: %v %+v %s, want authorized wildcard-coverable %s", d.Op(), ok, def.Meta, def.Confirm, confirm)
		}
	}
	if n == 0 {
		t.Fatal("no extension operations")
	}
	webName := "web"
	rule := dpol.Rule{
		Effect:  dpol.EffectAllow,
		Actions: []string{"service.ext.docker.*"},
		When:    []dpol.Cond{{Eq: &dpol.Cmp{Left: dpol.Expr{Ref: "resource.name"}, Right: dpol.Expr{Str: &webName}}}},
		Fields:  dpol.AllFields(),
	}
	if err := authz.CheckRules(metas, []dpol.Rule{rule}, nil); err != nil {
		t.Fatalf("a wildcard of extension writes: %v", err)
	}
	if !module.MatchOpPattern(rule.Actions[0], "service.ext.docker.pause") || !module.MatchOpPattern(rule.Actions[0], "service.ext.docker.purge") || metas["service.ext.docker.purge"].Mode != api.ModeAuthorized {
		t.Fatal("the wildcard covers the extension operations")
	}

	w.StartDocker(dockerState(), fakedocker.Options{})
	adoptContainer(t, w, "web")
	var show api.ServiceShowResult
	w.Must("alice", api.OpServiceShow, api.NameParams{Name: "web"}, &show)
	kill := api.Step{Intent: api.IntentServiceExt, Target: "web", Expect: show.Spec.Runtime.Docker.ID,
		Payload: []byte(`{"runtime":"docker","name":"kill","params":{"name":"web"}}`)}
	plan := api.Plan{RequestID: "req-final", Key: "ctl:final", Subject: "web", Steps: []api.Step{
		{Intent: api.IntentServiceExt, Target: "web", Expect: show.Spec.Runtime.Docker.ID, Payload: []byte(`{"runtime":"docker","name":"pause","params":{"name":"web"}}`)}, kill}}
	if err := w.Daemon(api.OpPlanApply, plan, nil); err == nil {
		t.Fatal("a final extension beside another step was accepted")
	}
	if s := containerStatus(w, "web"); s != "running" {
		t.Fatalf("the refused plan acted: %s", s)
	}
}
