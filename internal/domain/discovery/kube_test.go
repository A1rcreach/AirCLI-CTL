package discovery

import (
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

func qualified(r Result) map[string]ObjectVerdict {
	out := map[string]ObjectVerdict{}
	for _, o := range r.Objects {
		out[o.Qualified()] = o
	}
	return out
}

func workload(ns, kind, name string, anchors ...string) Object {
	return Object{Runtime: runtimes.Kube, Kind: ObjectWorkload, Name: name, Namespace: ns, Workload: kind, Anchors: anchors}
}

func kubeService(name, ns, kind, workload string) machine.Service {
	return machine.Service{Name: name, Origin: runtimes.OriginRegistered,
		Ref: machine.Ref{Kind: runtimes.Kube, Kube: &machine.KubeRef{Namespace: ns, Kind: kind, Name: workload}}}
}

// A Kubernetes workload is a runtime object like a compose project or a
// container: one a service names is claimed (R6); one no service names
// is pending, and the directory it anchors (a hostPath volume) is
// explained by it, reported once as the workload (R4). Objects are named
// by their runtime-qualified name.
func TestKubeWorkloads(t *testing.T) {
	l := layout.Layout{Root: "/r"}
	res := Resolve(Input{Root: "/r", Roots: layout.DefaultRoots(l),
		Services: []machine.Service{kubeService("shop", "apps", "deployment", "shop")},
		Objects: []Object{
			workload("apps", "deployment", "shop", "/r/services/shop-data"),
			workload("apps", "statefulset", "blog", "/r/services/blog-data"),
			{Runtime: runtimes.Docker, Kind: ObjectContainer, Name: "redis"},
		},
		Entries: []Entry{dir("services", "shop-data"), dir("services", "blog-data"), dir("services", "stray")}})
	o := qualified(res)
	if x := o["kube:apps/deployment/shop"]; x.Rule != RuleClaimed || x.Service != "shop" {
		t.Errorf("managed workload: %+v", x)
	}
	if x := o["kube:apps/statefulset/blog"]; x.Rule != RulePending || x.Service != "" {
		t.Errorf("new workload: %+v", x)
	}
	if x := o["docker:container/redis"]; x.Rule != RulePending {
		t.Errorf("container: %+v", x)
	}
	v := verdicts(res)
	if x := v["/r/services/blog-data"]; x.Rule != RuleExplained || x.Object != "kube:apps/statefulset/blog" {
		t.Errorf("blog-data: %+v", x)
	}
	// a claimed workload explains nothing: its anchors are its service's
	if x := v["/r/services/shop-data"]; x.Rule != RuleOrphan {
		t.Errorf("shop-data: %+v", x)
	}
	if x := v["/r/services/stray"]; x.Rule != RuleOrphan || x.Severity != SevWarn {
		t.Errorf("stray: %+v", x)
	}
	var names []string
	for _, x := range res.Objects {
		names = append(names, x.Qualified())
	}
	if !slices.Equal(names, []string{"docker:container/redis", "kube:apps/deployment/shop", "kube:apps/statefulset/blog"}) {
		t.Errorf("order: %v", names)
	}
}

// A workload whose anchors a service declares is covered by that service
// (R3) before any pending object explains it; a claimed workload never
// explains a directory.
func TestKubeWorkloadAnchorsCovered(t *testing.T) {
	l := layout.Layout{Root: "/r"}
	svc := kubeService("blog", "apps", "statefulset", "blog")
	res := Resolve(Input{Root: "/r", Roots: layout.DefaultRoots(l), Services: []machine.Service{svc},
		Objects: []Object{workload("apps", "statefulset", "blog", "/r/services/blog-data")},
		Entries: []Entry{dir("services", "blog-data")}})
	if x := qualified(res)["kube:apps/statefulset/blog"]; x.Rule != RuleClaimed || x.Service != "blog" {
		t.Fatalf("workload: %+v", x)
	}
}

// A workload is never judged by Docker's membership: a container named
// like it, or a project, does not claim it, and it is neither a member
// nor split.
func TestKubeWorkloadNotDockerMember(t *testing.T) {
	got := ResolveObjects([]Object{
		workload("apps", "deployment", "shop"),
		{Runtime: runtimes.Docker, Kind: ObjectProject, Name: "shop"},
		{Runtime: runtimes.Docker, Kind: ObjectContainer, Name: "shop-web-1", Project: "shop"},
	}, []machine.Service{dockerService("web", "shop-web-1", "")})
	by := map[string]ObjectVerdict{}
	for _, v := range got {
		by[v.Qualified()] = v
	}
	if x := by["kube:apps/deployment/shop"]; x.Rule != RulePending {
		t.Errorf("workload: %+v", x)
	}
	if x := by["docker:compose/shop"]; x.Rule != RuleSplit {
		t.Errorf("project: %+v", x)
	}
}
