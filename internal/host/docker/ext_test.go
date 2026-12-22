package docker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

func stateOf(e *fakedocker.Engine, name string) string {
	c, ok := e.ContainerByName(name)
	if !ok {
		return "absent"
	}
	return c.Status
}

// act records the undo, then acts, as the plan executor does.
func act(t *testing.T, b *Backend, r *spi.Ref, name, params string) ([]byte, *spi.Ref, error) {
	t.Helper()
	undo, err := b.ExtUndoOf(context.Background(), r, name, []byte(params))
	if err != nil {
		return nil, nil, err
	}
	now, err := b.ExtAct(context.Background(), r, name, []byte(params))
	return undo, now, err
}

// TestExtDescribe: the extensions follow the container's state; an
// absent container offers only create.
func TestExtDescribe(t *testing.T) {
	ctx := context.Background()
	b, _, _ := serveEngine(t, fakedocker.Options{})
	o, _ := b.Observe(ctx, ref("web"))
	c := b.Describe(ctx, ref("web"), o).Ext
	for _, name := range ObjectExtensions {
		if _, ok := c[name]; !ok {
			t.Errorf("no %s", name)
		}
	}
	for name, ok := range map[string]bool{extPause: true, extUnpause: false, extKill: true, extTop: true, extLogsExport: true, extLogsClear: true,
		extRemove: true, extRecreate: true, extCreate: false} {
		if c[name].OK != ok {
			t.Errorf("running, %s: %+v", name, c[name])
		}
	}
	gone := spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: "new"}}
	o, err := b.Observe(ctx, gone)
	if err != nil || o.Present {
		t.Fatalf("no ID: %+v %v", o, err)
	}
	c = b.Describe(ctx, gone, o).Ext
	if !c[extCreate].OK || c[extPause].Reason.Key != NoObject {
		t.Fatalf("absent: %+v", c)
	}
	o, _ = b.Observe(ctx, spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: "web"}})
	if o.Replaced != fakedocker.ID("web") || b.Describe(ctx, gone, o).Ext[extCreate].OK {
		t.Fatalf("name taken: %+v", o)
	}
}

// TestExtPauseKill: pause and unpause undo each other; kill sends the
// signal and is done once the container no longer runs.
func TestExtPauseKill(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	web := ref("web")
	undo, _, err := act(t, b, &web, extPause, `{"name":"web"}`)
	if err != nil || stateOf(e, "web") != "paused" {
		t.Fatalf("pause: %v %s", err, stateOf(e, "web"))
	}
	if err := b.ExtUndo(ctx, &web, extPause, undo); err != nil || stateOf(e, "web") != "running" {
		t.Fatalf("undo pause: %v %s", err, stateOf(e, "web"))
	}
	if _, _, err := act(t, b, &web, extKill, `{"name":"web","signal":"STOP"}`); !errors.Is(err, fault.Invalid) {
		t.Fatalf("bad signal: %v", err)
	}
	if done, _ := b.ExtDone(ctx, &web, extKill, nil); done {
		t.Fatal("kill done before it happened")
	}
	if _, _, err := act(t, b, &web, extKill, `{"name":"web","signal":"TERM"}`); err != nil || stateOf(e, "web") != "exited" {
		t.Fatalf("kill: %v %s", err, stateOf(e, "web"))
	}
	if done, err := b.ExtDone(ctx, &web, extKill, nil); !done || err != nil {
		t.Fatalf("kill done: %v %v", done, err)
	}
	if !slices.Contains(e.Requests(), "/v1.44/containers/"+fakedocker.ID("web")+"/kill?signal=TERM") {
		t.Fatalf("requests %v", e.Requests())
	}
	if _, err := b.ExtAct(ctx, &web, "exec", nil); !errors.Is(err, fault.Unsupported) {
		t.Fatalf("unknown: %v", err)
	}
}

// TestExtReads: top, the log export (control characters dropped) and
// the disk use.
func TestExtReads(t *testing.T) {
	ctx := context.Background()
	b, _, _ := serveEngine(t, fakedocker.Options{})
	web := ref("web")
	raw, err := b.ExtRead(ctx, &web, extTop, nil)
	if err != nil || !strings.Contains(string(raw), `"titles":["UID","PID","CMD"]`) {
		t.Fatalf("top: %s %v", raw, err)
	}
	raw, err = b.ExtRead(ctx, &web, extLogsExport, nil)
	var ex struct {
		Text string
		Cut  bool
	}
	_ = json.Unmarshal(raw, &ex)
	if err != nil || ex.Cut || strings.Count(ex.Text, "\n") != 4 || strings.Contains(ex.Text, "\x1b") || !strings.HasPrefix(ex.Text, "2026-12-01T08:00:00Z one\n") {
		t.Fatalf("export: %q %v", ex.Text, err)
	}
	raw, err = b.ExtRead(ctx, nil, extDF, nil)
	var df map[string]struct{ Count, Active int }
	_ = json.Unmarshal(raw, &df)
	if err != nil || df["images"].Count != 2 || df["containers"].Count != 2 || df["containers"].Active != 1 || df["volumes"].Count != 1 {
		t.Fatalf("df: %s %v", raw, err)
	}
	if _, err := b.ExtRead(ctx, nil, extTop, nil); !errors.Is(err, fault.Invalid) {
		t.Fatalf("top without a container: %v", err)
	}
}

// TestExtLogsClear truncates only the json-file at the engine's own
// place.
func TestExtLogsClear(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b, _, _ := serveEngine(t, fakedocker.Options{RootDir: root})
	id := fakedocker.ID("web")
	log := filepath.Join(root, "containers", id, id+"-json.log")
	if err := os.MkdirAll(filepath.Dir(log), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log, []byte(`{"log":"x"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	web := ref("web")
	if _, _, err := act(t, b, &web, extLogsClear, `{"name":"web"}`); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(log); st.Size() != 0 {
		t.Fatal("log not cleared")
	}
	if done, _ := b.ExtDone(ctx, &web, extLogsClear, nil); !done {
		t.Fatal("not done")
	}
	b2, _, _ := serveEngine(t, fakedocker.Options{RootDir: "relative"})
	if _, err := b2.ExtAct(ctx, &web, extLogsClear, nil); !errors.Is(err, fault.SafetyCheck) {
		t.Fatalf("log elsewhere: %v", err)
	}
}

// TestExtRemove: remove keeps every volume and leaves the name with no
// identity; purge drops the anonymous volumes only; a running
// container needs force.
func TestExtRemove(t *testing.T) {
	ctx := context.Background()
	st := world()
	st.Containers[1].Mounts = []fakedocker.Mount{{Type: "volume", Name: "anon1", Anonymous: true, Destination: "/x", RW: true}, {Type: "volume", Name: "data", Destination: "/data", RW: true}}
	st.Volumes = append(st.Volumes, fakedocker.Volume{Name: "anon1", Driver: "local"})
	sock := filepath.Join(t.TempDir(), "d.sock")
	e, err := fakedocker.Serve(sock, st, fakedocker.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	b := &Backend{Socket: sock, Units: &units{state: map[string]string{DefaultEngineUnit: "active"}}, Clock: fixed{}}
	web, job := ref("web"), ref("job")
	if _, _, err := act(t, b, &web, extRemove, `{"name":"web"}`); err == nil {
		t.Fatal("a running container removed without force")
	}
	_, now, err := act(t, b, &web, extRemove, `{"name":"web","force":true}`)
	if err != nil || stateOf(e, "web") != "absent" || now == nil || now.Docker.Name != "web" || now.Docker.ID != "" {
		t.Fatalf("remove: %v %+v", err, now)
	}
	if done, _ := b.ExtDone(ctx, &web, extRemove, nil); !done {
		t.Fatal("remove not done")
	}
	if len(e.State().Volumes) != 2 {
		t.Fatalf("volumes %+v", e.State().Volumes)
	}
	if _, _, err := act(t, b, &job, extPurge, `{"name":"job"}`); err != nil {
		t.Fatal(err)
	}
	if v := e.State().Volumes; len(v) != 1 || v[0].Name != "data" {
		t.Fatalf("purge: %+v", v)
	}
}

// TestExtRecreate: a recreate builds the new container from the old
// one's configuration (anonymous volumes mounted by name), swaps names,
// starts it and removes the old one; a new container that will not
// start puts the old one back; the undo restores the old one.
func TestExtRecreate(t *testing.T) {
	ctx := context.Background()
	st := world()
	st.Containers[0].Mounts = append(st.Containers[0].Mounts, fakedocker.Mount{Type: "volume", Name: "anon1", Anonymous: true, Destination: "/cache", RW: true})
	st.Images = append(st.Images, fakedocker.Image{ID: "sha256:" + fakedocker.ID("img2"), Tags: []string{"nginx:1.28"}}, fakedocker.Image{ID: "sha256:" + fakedocker.ID("bad"), Tags: []string{"nginx:bad"}})
	st.FailImages = []string{"nginx:bad"}
	sock := filepath.Join(t.TempDir(), "d.sock")
	e, err := fakedocker.Serve(sock, st, fakedocker.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	b := &Backend{Socket: sock, Units: &units{state: map[string]string{DefaultEngineUnit: "active"}}, Clock: fixed{}}
	web := ref("web")
	if _, _, err := act(t, b, &web, extRecreate, `{"name":"web","image":"nginx:9"}`); !errors.Is(err, fault.Invalid) || !strings.Contains(err.Error(), "pull it first") {
		t.Fatalf("missing image: %v", err)
	}
	_, _, err = act(t, b, &web, extRecreate, `{"name":"web","image":"nginx:bad"}`)
	if err == nil || stateOf(e, "web") != "running" {
		t.Fatalf("failed start: %v %s", err, stateOf(e, "web"))
	}
	if c, _ := e.ContainerByName("web"); c.ID != fakedocker.ID("web") || len(e.State().Containers) != 2 {
		t.Fatalf("not restored: %+v %d", c, len(e.State().Containers))
	}
	undo, now, err := act(t, b, &web, extRecreate, `{"name":"web","image":"nginx:1.28"}`)
	if err != nil || now == nil || now.Docker.ID == fakedocker.ID("web") {
		t.Fatalf("recreate: %v %+v", err, now)
	}
	c, _ := e.ContainerByName("web")
	if c.ID != now.Docker.ID || c.Image != "nginx:1.28" || c.Status != "running" || c.RestartPolicy != "unless-stopped" || c.User != "101" ||
		len(c.Ports) != 1 || c.Ports[0].HostPort != 8080 || !slices.ContainsFunc(c.Mounts, func(m fakedocker.Mount) bool { return m.Name == "anon1" && m.Destination == "/cache" }) {
		t.Fatalf("new container %+v", c)
	}
	if _, ok := e.ContainerByName("web" + oldSuffix); ok {
		t.Fatal("old container kept")
	}
	if done, _ := b.ExtDone(ctx, &web, extRecreate, nil); !done {
		t.Fatal("recreate not done")
	}
	// the old one is gone: the undo has nothing to restore
	if err := b.ExtUndo(ctx, &web, extRecreate, undo); err != nil {
		t.Fatal(err)
	}
	// an interrupted recreate (the old one renamed, the new one under the
	// name) is restored by the undo
	interrupted(t, b, e, now.Docker.ID)
}

// interrupted sets up a recreate a crash interrupted (the old container
// renamed and stopped, the new one under the name) and checks the undo
// restores the old one.
func interrupted(t *testing.T, b *Backend, e *fakedocker.Engine, id string) {
	t.Helper()
	cur, _ := e.ContainerByName("web")
	old := cur
	old.ID, old.Name, old.Status = fakedocker.ID("old"), "web"+oldSuffix, "exited"
	e.Set(old)
	u, _ := json.Marshal(recreateUndo{Name: "web", Old: old.ID, Running: true})
	r := spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: "web", ID: old.ID}}
	if err := b.ExtUndo(context.Background(), &r, extRecreate, u); err != nil {
		t.Fatal(err)
	}
	c, _ := e.ContainerByName("web")
	if c.ID != old.ID || c.Status != "running" {
		t.Fatalf("restore: %+v", c)
	}
	if _, ok := e.ContainerByName(id); ok {
		t.Fatal("new container kept")
	}
}

// TestExtCreate: create needs the image and a free name, starts the
// container and is undone by removing it (only one carrying the
// service's label).
func TestExtCreate(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	r := spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: "app"}}
	p := `{"container":"app","image":"nginx:1.27","command":["nginx","-g","daemon off;"],"env":["A=1"],"ports":[{"container":80,"host":8081,"proto":"tcp"}],` +
		`"mounts":[{"type":"bind","source":"/srv/apps/app/data","target":"/data"},{"type":"volume","source":"appvol","target":"/v"}],"restart":"unless-stopped","labels":{"airctl.service":"app"}}`
	undo, now, err := act(t, b, &r, extCreate, p)
	if err != nil || now == nil || now.Docker.ID == "" {
		t.Fatalf("create: %v %+v", err, now)
	}
	c, _ := e.ContainerByName("app")
	if c.Status != "running" || c.RestartPolicy != "unless-stopped" || len(c.Ports) != 1 || c.Ports[0].HostPort != 8081 || len(c.Mounts) != 2 || c.Env[0] != "A=1" {
		t.Fatalf("container %+v", c)
	}
	if _, _, err := act(t, b, &r, extCreate, p); !errors.Is(err, fault.Conflict) {
		t.Fatalf("name in use: %v", err)
	}
	if err := b.ExtUndo(ctx, &r, extCreate, undo); err != nil || stateOf(e, "app") != "absent" {
		t.Fatalf("undo: %v %s", err, stateOf(e, "app"))
	}
	if _, _, err := act(t, b, &r, extCreate, strings.Replace(p, "nginx:1.27", "nginx:9", 1)); !errors.Is(err, fault.Invalid) {
		t.Fatalf("missing image: %v", err)
	}
	web := spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: "web"}}
	u, _ := json.Marshal(createUndo{Name: "web", Service: "web"})
	if err := b.ExtUndo(ctx, &web, extCreate, u); !errors.Is(err, fault.SafetyCheck) || stateOf(e, "web") != "running" {
		t.Fatalf("foreign container: %v", err)
	}
}

// TestEnableDisable sets the restart policy.
func TestEnableDisable(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	if err := b.Act(ctx, ref("job"), spi.ActEnable); err != nil {
		t.Fatal(err)
	}
	if c, _ := e.ContainerByName("job"); c.RestartPolicy != RestartEnabled {
		t.Fatalf("enable: %+v", c)
	}
	o, _ := b.Observe(ctx, ref("job"))
	if d := b.Describe(ctx, ref("job"), o); d.Ops[spi.ActEnable].OK || !d.Ops[spi.ActDisable].OK {
		t.Fatalf("enabled: %+v", d.Ops)
	}
	if err := b.Act(ctx, ref("job"), spi.ActDisable); err != nil {
		t.Fatal(err)
	}
	if c, _ := e.ContainerByName("job"); c.RestartPolicy != "no" {
		t.Fatalf("disable: %+v", c)
	}
}

// TestExtImages: a tag (refused over an existing one) is undone by
// removing it; remove and prune; a pull with and without the registry
// credential.
func TestExtImages(t *testing.T) {
	ctx := context.Background()
	st := world()
	st.Images[1].Tags = nil
	st.Registry = []fakedocker.Image{{ID: "sha256:" + fakedocker.ID("redis"), Tags: []string{"registry.example:5000/redis:7"}, Size: 5}}
	st.RegistryAuth = "bob:s3cret"
	sock := filepath.Join(t.TempDir(), "d.sock")
	e, err := fakedocker.Serve(sock, st, fakedocker.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	b := &Backend{Socket: sock, Units: &units{state: map[string]string{DefaultEngineUnit: "active"}}, Clock: fixed{}}
	undo, _, err := act(t, b, nil, extImageTag, `{"image":"nginx:1.27","tag":"mirror/nginx:stable"}`)
	if err != nil {
		t.Fatal(err)
	}
	if i := e.State().Images[0]; !slices.Contains(i.Tags, "mirror/nginx:stable") {
		t.Fatalf("tag: %+v", i)
	}
	if _, _, err := act(t, b, nil, extImageTag, `{"image":"nginx:1.27","tag":"mirror/nginx:stable"}`); !errors.Is(err, fault.Conflict) {
		t.Fatalf("tag over a tag: %v", err)
	}
	if err := b.ExtUndo(ctx, nil, extImageTag, undo); err != nil || slices.Contains(e.State().Images[0].Tags, "mirror/nginx:stable") {
		t.Fatalf("untag: %v %+v", err, e.State().Images[0])
	}
	if _, _, err := act(t, b, nil, extImagePrune, `{}`); err != nil || len(e.State().Images) != 1 {
		t.Fatalf("prune: %v %+v", err, e.State().Images)
	}
	if _, _, err := act(t, b, nil, extImageRemove, `{"image":"../x"}`); !errors.Is(err, fault.Invalid) {
		t.Fatalf("bad ref: %v", err)
	}
	var lines []string
	p := []byte(`{"image":"registry.example:5000/redis:7","auth":"secret://reg"}`)
	if err := b.ExtLong(ctx, extImagePull, p, nil, func(l string) { lines = append(lines, l) }); err == nil || !strings.Contains(err.Error(), "authentication required") {
		t.Fatalf("pull without credential: %v", err)
	}
	lines = nil
	if err := b.ExtLong(ctx, extImagePull, p, []byte("bob:s3cret"), func(l string) { lines = append(lines, l) }); err != nil {
		t.Fatalf("pull: %v %v", err, lines)
	}
	if len(lines) != 4 || !strings.Contains(lines[3], "Downloaded newer image") {
		t.Fatalf("progress %q", lines)
	}
	if _, err := b.ExtRead(ctx, nil, extDF, nil); err != nil {
		t.Fatal(err)
	}
	if done, _ := b.ExtDone(ctx, nil, extImageRemove, []byte(`{"image":"registry.example:5000/redis:7"}`)); done {
		t.Fatal("present image reported removed")
	}
	if _, _, err := act(t, b, nil, extImageRemove, `{"image":"registry.example:5000/redis:7"}`); err != nil {
		t.Fatal(err)
	}
	if done, _ := b.ExtDone(ctx, nil, extImageRemove, []byte(`{"image":"registry.example:5000/redis:7"}`)); !done {
		t.Fatal("removed image not done")
	}
	if registry("nginx:1") != "docker.io" || registry("ghcr.io/a/b") != "ghcr.io" || registry("localhost/x") != "localhost" {
		t.Fatal("registry")
	}
}
