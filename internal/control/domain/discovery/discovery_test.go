package discovery

import (
	"slices"
	"strings"
	"testing"
)

const now = int64(1_000_000)

func running(name string) Object {
	return Object{Kind: KindContainer, Name: name, ID: name + "-id", Status: "running", Restart: "unless-stopped", Created: now - 3600, Labels: map[string]string{}}
}

func project(name string, members ...Member) Object {
	return Object{Kind: KindProject, Name: name, Status: "running", Created: now - 3600, Labels: map[string]string{}, Members: members,
		WorkingDir: "/srv/" + name}
}

func member(name string) Member {
	return Member{Name: name, ID: name + "-id", Status: "running", Restart: "always"}
}

func in(objs ...Object) Input {
	return Input{Now: now, Listings: []Listing{{Source: "docker", Runtime: "docker", Listed: true, Policy: Defaults(), Objects: objs}}, FirstSeen: map[string]int64{}, Missing: map[string]int64{}}
}

func item(p Resolution, key string) Item {
	for _, it := range p.Items {
		if it.Key() == key {
			return it
		}
	}
	return Item{}
}

func registers(p Resolution, service string) bool {
	for _, it := range p.Register {
		if it.Service == service {
			return true
		}
	}
	return false
}

// A compose project is registered as one service named for the project;
// its member containers are not items of their own (R7); a container
// outside any project is registered alone, named for the container.
func TestRegistrationUnit(t *testing.T) {
	web := running("shop-web-1")
	web.Project = "shop"
	p := Resolve(in(project("Shop", member("shop-web-1")), web, running("Redis_Cache")))
	if !registers(p, "shop") || !registers(p, "redis-cache") || len(p.Register) != 2 {
		t.Fatalf("register %+v", p.Register)
	}
	if item(p, "container/shop-web-1").Outcome != "" {
		t.Fatalf("a member is an item: %+v", p.Items)
	}
}

// Nothing is registered before it is stable, nor in mode suggest, nor
// under a taken name, nor when an admin ignores it.
func TestStabilityModesAndConflicts(t *testing.T) {
	fresh := running("fresh")
	fresh.Created = now - 10
	p := Resolve(in(fresh))
	if it := item(p, "container/fresh"); it.Outcome != OutcomePending || it.StableAt != now-10+60 || len(p.Register) != 0 {
		t.Fatalf("fresh: %+v", it)
	}
	// seen long ago but created recently counts from the earlier of both
	x := in(fresh)
	x.FirstSeen["container/fresh"] = now - 600
	if p := Resolve(x); !registers(p, "fresh") {
		t.Fatal("the earlier first-seen counts")
	}
	x = in(running("app"))
	x.Listings[0].Policy.Mode = ModeSuggest
	if p := Resolve(x); len(p.Register) != 0 || item(p, "container/app").Outcome != OutcomePending {
		t.Fatalf("suggest: %+v", p)
	}
	x = in(running("app"))
	x.Names = []string{"app"}
	if it := item(Resolve(x), "container/app"); it.Outcome != OutcomeSkipped || !strings.Contains(it.Reason, "taken") {
		t.Fatalf("taken: %+v", it)
	}
	x = in(running("app"))
	x.Ignored = []string{"container/app"}
	if it := item(Resolve(x), "container/app"); it.Outcome != OutcomeIgnored {
		t.Fatalf("ignored: %+v", it)
	}
}

// The exclusions: never a one-off, a self-removing container, one an
// orchestrator or a tool keeps, AirCreach's own, one never started, a
// finished job, a name the settings exclude; a stopped one only while
// include_stopped is on.
func TestExclusions(t *testing.T) {
	cases := map[string]func(*Object){
		"oneoff":     func(o *Object) { o.Oneoff = true },
		"autoremove": func(o *Object) { o.AutoRemove = true },
		"swarm":      func(o *Object) { o.Labels["com.docker.swarm.service.id"] = "x" },
		"k8s":        func(o *Object) { o.Labels["io.kubernetes.pod.name"] = "x" },
		"buildx":     func(o *Object) { o.Name = "buildx_buildkit_default" },
		"testcont":   func(o *Object) { o.Labels["org.testcontainers"] = "true" },
		"devcont":    func(o *Object) { o.Labels["devcontainer.local_folder"] = "/x" },
		"own":        func(o *Object) { o.Labels["airctl.service"] = "web" },
		"marked":     func(o *Object) { o.Labels["aircreach.ignore"] = "true" },
		"created":    func(o *Object) { o.Status = "created" },
		"job":        func(o *Object) { o.Status, o.ExitCode, o.Restart = "exited", 0, "no" },
		"excluded":   func(o *Object) { o.Name = "tmp-build" },
	}
	for name, mut := range cases {
		o := running("c")
		mut(&o)
		x := in(o)
		x.Listings[0].Policy.ExcludeNames = []string{"tmp-*"}
		if it := Resolve(x).Items[0]; it.Outcome != OutcomeSkipped || it.Reason == "" {
			t.Errorf("%s: %+v", name, it)
		}
	}
	crashed := running("c")
	crashed.Status, crashed.ExitCode, crashed.Restart = "exited", 1, "no"
	if it := Resolve(in(crashed)).Items[0]; it.Outcome != OutcomePending {
		t.Errorf("a failed container is a service: %+v", it)
	}
	stopped := running("c")
	stopped.Status = "exited"
	stopped.ExitCode = 137
	x := in(stopped)
	x.Listings[0].Policy.IncludeStopped = false
	if it := Resolve(x).Items[0]; it.Outcome != OutcomeSkipped {
		t.Errorf("stopped excluded: %+v", it)
	}
	// a project whose members all finished is a job; one with a member
	// that finished beside running ones is a service
	done := Member{Name: "init", Status: "exited", ExitCode: 0, Restart: "no"}
	if it := Resolve(in(project("jobs", done))).Items[0]; it.Outcome != OutcomeSkipped {
		t.Errorf("finished project: %+v", it)
	}
	if it := Resolve(in(project("app", member("app-web-1"), done))).Items[0]; it.Outcome != OutcomePending {
		t.Errorf("project with a finished init member: %+v", it)
	}
}

// A member claimed alone splits its project (R8): the project and its
// other members are neither registered nor merged.
func TestSplitProject(t *testing.T) {
	gw, hp := running("gateway"), running("homepage")
	gw.Project, hp.Project = "gw", "gw"
	x := in(project("gw", member("gateway"), member("homepage")), gw, hp)
	x.Claims = []Claim{{Service: "homepage", Origin: "adopted", Container: "homepage", ID: "homepage-id", Pinned: true}}
	x.Names = []string{"homepage"}
	p := Resolve(x)
	if len(p.Register) != 0 {
		t.Fatalf("registered: %+v", p.Register)
	}
	if it := item(p, "compose/gw"); it.Outcome != OutcomeSkipped || it.Rule != RuleSplit {
		t.Errorf("project: %+v", it)
	}
	if it := item(p, "container/gateway"); it.Outcome != OutcomeSkipped || it.Rule != RuleSplit {
		t.Errorf("gateway: %+v", it)
	}
	if it := item(p, "container/homepage"); it.Outcome != OutcomeRegistered || it.Service != "homepage" {
		t.Errorf("homepage: %+v", it)
	}
}

// A claim follows its object: a container recreated under its name gets
// its new ID, anchors follow; a managed container is left to its install.
func TestRefresh(t *testing.T) {
	c := running("api")
	c.ID, c.Binds = "new", []string{"/srv/api/data"}
	x := in(c)
	x.Claims = []Claim{{Service: "api", Origin: "registered", Container: "api", ID: "old", Auto: true}}
	p := Resolve(x)
	if len(p.Refresh) != 1 || p.Refresh[0].ID != "new" || p.Refresh[0].Anchors[0] != "/srv/api/data" {
		t.Fatalf("refresh %+v", p.Refresh)
	}
	x.Claims[0].Origin = "managed"
	if p := Resolve(x); len(p.Refresh) != 0 {
		t.Fatalf("managed refreshed: %+v", p.Refresh)
	}
}

// An automatic registration whose object is gone is removed only once
// the engine answered, the grace passed, nobody took it over and
// discovery is not off.
func TestGone(t *testing.T) {
	claim := Claim{Runtime: "docker", Service: "old", Origin: "registered", Container: "old", Auto: true}
	x := in()
	x.Claims = []Claim{claim}
	p := Resolve(x)
	if len(p.Gone) != 1 || p.Gone[0].Collect || p.Missing["old"] != now {
		t.Fatalf("first miss: %+v", p)
	}
	x.Missing = map[string]int64{"old": now - 3600}
	if p := Resolve(x); !p.Gone[0].Collect {
		t.Fatalf("past the grace: %+v", p.Gone)
	}
	x.Listings[0].Listed = false
	if p := Resolve(x); len(p.Gone) != 0 || p.Missing["old"] != now-3600 {
		t.Fatalf("unlisted engine judged: %+v", p)
	}
	x.Listings[0].Listed = true
	x.Claims[0].Pinned = true
	if p := Resolve(x); p.Gone[0].Collect {
		t.Fatal("a pinned registration collected")
	}
	x.Claims[0].Pinned, x.Listings[0].Policy.Mode = false, ModeOff
	if p := Resolve(x); p.Gone[0].Collect {
		t.Fatal("collected in mode off")
	}
	x.Listings[0].Policy.Mode = ModeAuto
	x.Claims[0].Auto = false
	if p := Resolve(x); p.Gone[0].Collect {
		t.Fatal("an admin's registration collected")
	}
	// back before the grace: no longer missing
	x.Claims[0].Auto = true
	x.Listings[0].Objects = []Object{running("old")}
	if p := Resolve(x); len(p.Gone) != 0 || p.Missing["old"] != 0 {
		t.Fatalf("back: %+v", p)
	}
}

func TestServiceName(t *testing.T) {
	for in, want := range map[string]string{"Redis_Cache": "redis-cache", "a..b": "a-b", "--x--": "x", "airctl": "airctl", "___": ""} {
		if got := ServiceName(in); got != want {
			t.Errorf("ServiceName(%q) = %q, want %q", in, got, want)
		}
	}
	if it := Resolve(in(running("airctl-x"))).Items[0]; it.Outcome != OutcomeSkipped {
		t.Errorf("reserved: %+v", it)
	}
}

// Resolution dedupes a key two sources list (the first wins), maps a
// candidate to the service roots its anchors lie in, and never judges
// gone a claim whose runtime no source listed.
func TestResolveStages(t *testing.T) {
	o := running("app")
	o.Binds = []string{"/srv/apps/app/data"}
	x := in(o)
	x.Listings = append(x.Listings, Listing{Source: "other", Runtime: "docker", Listed: true, Policy: Defaults(), Objects: []Object{o}})
	x.Roots = []Root{{Name: "apps", Path: "/srv/apps", Managed: true}, {Name: "opt", Path: "/opt"}}
	x.Claims = []Claim{{Runtime: "kube", Service: "k", Origin: "registered", Container: "k", Auto: true}}
	r := Resolve(x)
	if r.Duplicates != 1 || len(r.Items) != 1 || r.Items[0].Source != "docker" || !slices.Equal(r.Items[0].Roots, []string{"apps"}) {
		t.Fatalf("%+v", r)
	}
	if len(r.Gone) != 0 {
		t.Fatalf("unlisted runtime judged gone: %+v", r.Gone)
	}
	x.Listings[0].Policy.Mode = ModeOff
	if f := Resolve(x).Finals(); len(f.Register)+len(f.Refresh)+len(f.Collect) != 0 {
		t.Fatalf("mode off wrote: %+v", f)
	}
	if s := (Source{Cadence: 30}); s.Due(100, 80) || !s.Due(110, 80) || !s.Due(1, 0) {
		t.Fatal("cadence")
	}
}
