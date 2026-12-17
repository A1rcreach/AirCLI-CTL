package discovery

import (
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

func verdicts(r Result) map[string]Verdict {
	out := map[string]Verdict{}
	for _, v := range r.Dirs {
		out[v.Path] = v
	}
	return out
}

func objects(r Result) map[string]ObjectVerdict {
	out := map[string]ObjectVerdict{}
	for _, o := range r.Objects {
		out[o.Key()] = o
	}
	return out
}

func dir(root, rel string) Entry {
	return Entry{Root: root, Rel: rel, Path: "/r/" + root + "/" + rel, IsDir: true}
}

func container(name, project string, anchors ...string) Object {
	return Object{Kind: ObjectContainer, Name: name, Project: project, Anchors: anchors}
}

func dockerService(name, container, project string, anchors ...string) machine.Service {
	return machine.Service{Name: name, Origin: runtimes.OriginRegistered,
		Ref:     machine.Ref{Kind: runtimes.Docker, Docker: &machine.DockerRef{Name: container, Project: project}},
		Monitor: machine.Monitor{Anchors: anchors}}
}

// The builtin root services ({service}): a service's directory is R2,
// an unknown directory a warning (R5), hidden entries and notes ignored.
func TestBuiltinRoot(t *testing.T) {
	l := layout.Layout{Root: "/r"}
	res := Resolve(Input{Root: "/r", Roots: layout.DefaultRoots(l),
		Services: []machine.Service{{Name: "web", Home: "services", Origin: runtimes.OriginManaged}},
		Entries:  []Entry{dir("services", "web"), dir("services", "old"), dir("services", ".git"), {Root: "services", Rel: "README.md", Path: "/r/services/README.md"}}})
	v := verdicts(res)
	if x := v["/r/services/web"]; x.Rule != RuleHome || !slices.Equal(x.Services, []string{"web"}) {
		t.Errorf("web: %+v", x)
	}
	if x := v["/r/services/old"]; x.Rule != RuleOrphan || x.Severity != SevWarn {
		t.Errorf("old: %+v", x)
	}
	if v["/r/services/.git"].Rule != RuleIgnored || v["/r/services/README.md"].Rule != RuleIgnored {
		t.Errorf("ignored: %+v", res.Dirs)
	}
}

// A {group}/{service} root: the first level are groups (never services),
// the second services; an anchor at group level is refused (it would
// cover every service of the group); a watched root's orphan is info.
func TestGroupRoot(t *testing.T) {
	apps := layout.ServiceRoot{Name: "apps", Path: "/r/apps", Pattern: layout.PatternGroup, Mode: layout.RootManaged}
	lab := layout.ServiceRoot{Name: "lab", Path: "/r/lab", Pattern: layout.PatternService, Mode: layout.RootWatch}
	res := Resolve(Input{Root: "/r", Roots: []layout.ServiceRoot{apps, lab},
		Services: []machine.Service{
			{Name: "shop", Home: "apps", Group: "web", Origin: runtimes.OriginManaged},
			dockerService("wide", "wide", "", "/r/apps/web"), // group level: refused
		},
		Entries: []Entry{dir("apps", "web"), dir("apps", "web/shop"), dir("apps", "web/blog"), dir("lab", "toy")}})
	v := verdicts(res)
	if x := v["/r/apps/web"]; x.Rule != RuleGroup {
		t.Errorf("group: %+v", x)
	}
	if x := v["/r/apps/web/shop"]; x.Rule != RuleHome || x.Group != "web" || x.Name != "shop" {
		t.Errorf("shop: %+v", x)
	}
	if x := v["/r/apps/web/blog"]; x.Rule != RuleOrphan || x.Severity != SevWarn {
		t.Errorf("blog (a group-level anchor covers nothing): %+v", x)
	}
	if x := v["/r/lab/toy"]; x.Rule != RuleOrphan || x.Severity != SevInfo {
		t.Errorf("watched orphan: %+v", x)
	}
}

// One directory used by several containers, each its own service: the
// directory is covered by all of them (N:1), not unregistered.
func TestSharedDirectory(t *testing.T) {
	l := layout.Layout{Root: "/r"}
	res := Resolve(Input{Root: "/r", Roots: layout.DefaultRoots(l),
		Services: []machine.Service{
			dockerService("redis", "redis", "", "/r/services/stack/redis"),
			dockerService("pg", "pg", "", "/r/services/stack/pg"),
		},
		Objects: []Object{container("redis", "", "/r/services/stack/redis"), container("pg", "", "/r/services/stack/pg")},
		Entries: []Entry{dir("services", "stack")}})
	if x := verdicts(res)["/r/services/stack"]; x.Rule != RuleCovered || !slices.Equal(x.Services, []string{"pg", "redis"}) {
		t.Fatalf("stack: %+v", x)
	}
	for _, o := range res.Objects {
		if o.Rule != RuleClaimed {
			t.Errorf("object %s: %+v", o.Key(), o)
		}
	}
}

// The gateway case: compose project gw (gateway, homepage, a certbot
// that exited) brought up from /r/services/gateway; homepage was taken
// over alone. The project is split (R8): neither it nor its other
// members are registered; homepage is claimed (R6); the directory is
// covered by homepage's anchor, and an unclaimed directory of the
// project is explained by the project, reported once (R4).
func TestPartialClaimSplitsProject(t *testing.T) {
	l := layout.Layout{Root: "/r"}
	gw := Object{Kind: ObjectProject, Name: "gw", Anchors: []string{"/r/services/gateway", "/r/services/certs"}}
	res := Resolve(Input{Root: "/r", Roots: layout.DefaultRoots(l),
		Services: []machine.Service{dockerService("homepage", "homepage", "", "/r/services/gateway/site")},
		Objects: []Object{gw, container("gateway", "gw", "/r/services/gateway/conf"), container("homepage", "gw", "/r/services/gateway/site"),
			container("certbot", "gw", "/r/services/certs")},
		Entries: []Entry{dir("services", "gateway"), dir("services", "certs")}})
	o := objects(res)
	if x := o["compose/gw"]; x.Rule != RuleSplit || x.Service != "" {
		t.Errorf("project: %+v", x)
	}
	if x := o["container/homepage"]; x.Rule != RuleClaimed || x.Service != "homepage" {
		t.Errorf("homepage: %+v", x)
	}
	for _, k := range []string{"container/gateway", "container/certbot"} {
		if x := o[k]; x.Rule != RuleSplit {
			t.Errorf("%s: %+v", k, x)
		}
	}
	v := verdicts(res)
	if x := v["/r/services/gateway"]; x.Rule != RuleCovered || !slices.Equal(x.Services, []string{"homepage"}) {
		t.Errorf("gateway dir: %+v", x)
	}
	if x := v["/r/services/certs"]; x.Rule != RuleExplained || x.Object == "" {
		t.Errorf("certs dir: %+v", x)
	}
}

// The project registered whole claims its members (R6 through the
// project); an unclaimed project's members are not units of their own
// (R7).
func TestProjectClaimsMembers(t *testing.T) {
	objs := []Object{{Kind: ObjectProject, Name: "p"}, container("p-web-1", "p"), {Kind: ObjectProject, Name: "q"}, container("q-db-1", "q")}
	o := map[string]ObjectVerdict{}
	for _, v := range ResolveObjects(objs, []machine.Service{dockerService("p", "", "p")}) {
		o[v.Key()] = v
	}
	if o["compose/p"].Rule != RuleClaimed || o["container/p-web-1"].Rule != RuleClaimed || o["container/p-web-1"].Service != "p" {
		t.Errorf("p: %+v", o)
	}
	if o["compose/q"].Rule != RulePending || o["container/q-db-1"].Rule != RuleMember {
		t.Errorf("q: %+v", o)
	}
}

// Covers: an anchor at or below the service level covers its service's
// directory; one at the root or above it, or wider, covers nothing.
func TestCovers(t *testing.T) {
	r := layout.DefaultRoots(layout.Layout{Root: "/r"})[0]
	for _, c := range []struct {
		a, p string
		want bool
	}{
		{"/r/services/a", "/r/services/a", true},
		{"/r/services/a/data", "/r/services/a", true},
		{"/r/services/a", "/r/services/a/x", true},
		{"/r/services", "/r/services/a", false},
		{"/r", "/r/services/a", false},
		{"/", "/r/services/a", false},
		{"/r/services/b", "/r/services/a", false},
	} {
		if got := Covers(r, c.a, c.p); got != c.want {
			t.Errorf("Covers(%s, %s) = %v", c.a, c.p, got)
		}
	}
}
