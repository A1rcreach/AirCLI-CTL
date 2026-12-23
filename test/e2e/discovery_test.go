package e2e_test

import (
	"context"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// discoveryWorld is a world with the engine of dockerState and a clock
// discovery's windows follow.
func discoveryWorld(t *testing.T, st fakedocker.State) (*world.World, *hostfake.Clock) {
	t.Helper()
	clk := &hostfake.Clock{}
	w := world.NewWith(t, world.Options{Clock: clk})
	w.StartDocker(st, fakedocker.Options{})
	return w, clk
}

// pass runs one discovery pass and fails on a step error.
func pass(t *testing.T, w *world.World) api.DiscoveryRunResult {
	t.Helper()
	r, err := w.CTL.Discovery.Pass(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Errors) != 0 {
		t.Fatalf("pass errors: %+v", r.Errors)
	}
	return r
}

func showSvc(t *testing.T, w *world.World, name string) api.ServiceShowResult {
	t.Helper()
	var s api.ServiceShowResult
	w.Must("alice", api.OpServiceShow, api.NameParams{Name: name}, &s)
	return s
}

// Docker discovery in mode auto: an object is registered once it has been
// seen for the stable window (an automatic registration: observed only,
// monitoring off), audited as the internal principal; a recreated
// container is followed (its ID); a vanished one is removed only after
// the grace and only while the engine is listed.
func TestDockerDiscoveryRegistersFollowsAndCollects(t *testing.T) {
	t.Parallel()
	w, clk := discoveryWorld(t, dockerState())
	if r := pass(t, w); r.Mode != "auto" || !r.Ready || len(r.Registered) != 0 || r.Pending != 1 {
		t.Fatalf("first sight: %+v", r)
	}
	clk.Advance(30 * time.Second)
	if r := pass(t, w); len(r.Registered) != 0 {
		t.Fatalf("registered within the stable window: %+v", r)
	}
	clk.Advance(31 * time.Second)
	if r := pass(t, w); !slices.Equal(r.Registered, []string{"web"}) {
		t.Fatalf("after the stable window: %+v", r)
	}
	s := showSvc(t, w, "web")
	if !s.Info.Auto || s.Info.Pinned || s.Info.Origin != "registered" || s.Info.Home != "" {
		t.Fatalf("discovered record: %+v", s.Info)
	}
	if s.Monitor.Enabled == nil || *s.Monitor.Enabled {
		t.Fatalf("an automatic registration is not monitored: %+v", s.Monitor)
	}
	if n := ctlCount(t, w, "SELECT count(*) FROM audit WHERE op='service.discovery.sync' AND account='system:discovery'"); n == 0 {
		t.Fatal("the registration is not audited as the discovery principal")
	}
	var c api.CandidatesResult
	w.Must("alice", api.OpServiceCandidates, api.Empty{}, &c)
	if i := slices.IndexFunc(c.Candidates, func(x api.Candidate) bool { return x.Ref.Docker != nil && x.Ref.Docker.Name == "web" }); i < 0 || c.Candidates[i].Service != "web" {
		t.Fatalf("the candidate names its service: %+v", c.Candidates)
	}
	if r := pass(t, w); len(r.Registered)+len(r.Refreshed)+len(r.Removed) != 0 {
		t.Fatalf("a settled pass changed something: %+v", r)
	}

	// recreated: the record follows the new container
	n := w.Docker.Recreate("web", "web2")
	if r := pass(t, w); !slices.Equal(r.Refreshed, []string{"web"}) {
		t.Fatalf("recreated: %+v", r)
	}
	if d := showSvc(t, w, "web").Spec.Runtime.Docker; d == nil || d.ID != n.ID {
		t.Fatalf("not followed: %+v", d)
	}

	// gone: kept through the grace, then removed
	w.Docker.Remove(n.ID)
	if r := pass(t, w); len(r.Removed) != 0 {
		t.Fatalf("removed at once: %+v", r)
	}
	clk.Advance(30 * time.Minute)
	if r := pass(t, w); len(r.Removed) != 0 {
		t.Fatalf("removed within the grace: %+v", r)
	}
	clk.Advance(31 * time.Minute)
	if r := pass(t, w); !slices.Equal(r.Removed, []string{"web"}) {
		t.Fatalf("after the grace: %+v", r)
	}
	if err := w.As("alice", api.OpServiceShow, api.NameParams{Name: "web"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("collected record still there: %v", err)
	}
}

// An engine that does not answer judges nothing gone: a discovered
// record outlives any grace while Docker is down.
func TestDockerDiscoveryKeepsWhileEngineDown(t *testing.T) {
	t.Parallel()
	w, clk := discoveryWorld(t, dockerState())
	pass(t, w)
	clk.Advance(2 * time.Minute)
	pass(t, w)
	_ = w.Docker.Close()
	for i := 0; i < 3; i++ {
		clk.Advance(2 * time.Hour)
		r, err := w.CTL.Discovery.Pass(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if r.Ready || len(r.Removed) != 0 {
			t.Fatalf("engine down: %+v", r)
		}
	}
	showSvc(t, w, "web")
}

// Mode suggest lists what auto would register and registers nothing; an
// ignored object is never registered; mode off runs no step.
func TestDockerDiscoveryModesAndIgnore(t *testing.T) {
	t.Parallel()
	w, clk := discoveryWorld(t, dockerState())
	set := func(key, v string) {
		w.Must("alice", api.OpSettingSystemSet, api.SettingSetParams{Key: key, Value: []byte(v)}, nil)
	}
	set("discovery.docker.mode", `"suggest"`)
	pass(t, w)
	clk.Advance(2 * time.Minute)
	if r := pass(t, w); r.Mode != "suggest" || len(r.Registered) != 0 {
		t.Fatalf("suggest registered: %+v", r)
	}
	var pend api.DiscoveryPendingResult
	w.Must("alice", api.OpServiceDiscoveryPending, api.Empty{}, &pend)
	if len(pend.Items) == 0 {
		t.Fatalf("nothing suggested: %+v", pend)
	}
	for _, it := range pend.Items {
		if it.Source != "docker" || it.Roots == nil {
			t.Fatalf("item without its source or roots: %+v", it)
		}
	}
	w.Must("alice", api.OpServiceDiscoveryIgnore, api.DiscoveryIgnoreParams{Key: "container/web"}, nil)
	set("discovery.docker.mode", `"auto"`)
	if r := pass(t, w); len(r.Registered) != 0 {
		t.Fatalf("an ignored object registered: %+v", r)
	}
	if err := w.As("bob", api.OpServiceDiscoveryIgnore, api.DiscoveryIgnoreParams{Key: "container/web", Unignore: true}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob changes the ignore list: %v", err)
	}
	if err := w.As("alice", api.OpServiceDiscoveryIgnore, api.DiscoveryIgnoreParams{Key: "bogus"}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("a malformed key: %v", err)
	}
	w.Must("alice", api.OpServiceDiscoveryIgnore, api.DiscoveryIgnoreParams{Key: "container/web", Unignore: true}, nil)
	set("discovery.docker.mode", `"off"`)
	if r := pass(t, w); len(r.Registered) != 0 {
		t.Fatalf("mode off registered: %+v", r)
	}
	set("discovery.docker.mode", `"auto"`)
	if r := pass(t, w); !slices.Equal(r.Registered, []string{"web"}) {
		t.Fatalf("unignored: %+v", r)
	}
}

// An admin takes a discovered container over by adopting it under the
// discovered name: the record is pinned and adopted, discovery never
// removes it; another name is refused (one object, one service).
func TestDockerDiscoveryTakeover(t *testing.T) {
	t.Parallel()
	w, clk := discoveryWorld(t, dockerState())
	pass(t, w)
	clk.Advance(2 * time.Minute)
	pass(t, w)
	other := api.ServiceAdoptParams{Source: "container", Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "web"}}, Name: "site", DryRun: true}
	if err := w.As("alice", api.OpServiceAdopt, other, nil); world.Code(err) != api.CodeConflict || !strings.Contains(err.Error(), "err.detail.service.which_discovery_registered_adopt") {
		t.Fatalf("adopt under another name: %v", err)
	}
	res := adoptContainer(t, w, "web")
	if res.Spec.Runtime.Docker == nil {
		t.Fatalf("adopted: %+v", res.Spec)
	}
	s := showSvc(t, w, "web")
	if !s.Info.Pinned || s.Info.Origin != "adopted" {
		t.Fatalf("taken over: %+v", s.Info)
	}
	c, _ := w.Docker.ContainerByName("web")
	w.Docker.Remove(c.ID)
	pass(t, w)
	clk.Advance(2 * time.Hour)
	if r := pass(t, w); len(r.Removed) != 0 {
		t.Fatalf("a pinned service removed: %+v", r)
	}
	showSvc(t, w, "web")
}

// One object, one service across the compose boundary: a project whose
// member container is a service is not adopted, nor is a member of a
// project that is one; discovery registers the project, never its
// members.
func TestDockerDiscoveryProjectExclusive(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "compose.yaml")
	if err := os.WriteFile(file, []byte(composeText), 0o640); err != nil {
		t.Fatal(err)
	}
	st := composeState(file)
	st.Containers = slices.DeleteFunc(st.Containers, func(c fakedocker.Container) bool { return c.Name == "web" })
	w, clk := discoveryWorld(t, st)
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "db",
		Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "shop-db-1"}}}, nil)
	project := api.ServiceRegisterParams{Name: "shop", Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Project: "shop"}}}
	if err := w.As("alice", api.OpServiceRegister, project, nil); world.Code(err) != api.CodeConflict || !strings.Contains(err.Error(), "err.detail.service.service") {
		t.Fatalf("project with a claimed member: %v", err)
	}
	pass(t, w)
	clk.Advance(2 * time.Minute)
	if r := pass(t, w); len(r.Registered) != 0 {
		t.Fatalf("registered past a claimed member: %+v", r)
	}
	w.Must("alice", api.OpServiceDelete, api.NameParams{Name: "db"}, nil)
	if r := pass(t, w); !slices.Equal(r.Registered, []string{"shop"}) {
		t.Fatalf("project: %+v", r)
	}
	member := api.ServiceRegisterParams{Name: "api", Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "shop-api-1"}}}
	if err := w.As("alice", api.OpServiceRegister, member, nil); world.Code(err) != api.CodeConflict || !strings.Contains(err.Error(), "err.detail.service.which_discovery_registered_adopt") {
		t.Fatalf("member of a claimed project: %v", err)
	}
}
