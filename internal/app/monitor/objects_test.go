package monitor

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/discovery"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

type fakeServices []machine.Service

func (f fakeServices) All(context.Context) ([]machine.Service, error) { return f, nil }
func (f fakeServices) Get(context.Context, string) (machine.Service, error) {
	return machine.Service{}, fault.User(fault.NotFound, "err.detail.service.no", nil, "no")
}
func (f fakeServices) Resource(context.Context, string) (access.Resource, error) {
	return access.Resource{}, nil
}

type fakeRoots struct{ cat layout.Catalog }

func (f fakeRoots) Catalog(context.Context) (layout.Catalog, error) { return f.cat, nil }

// fakeTree lists fixed entries per directory.
type fakeTree map[string][]spi.TreeItem

func (f fakeTree) Items(_ context.Context, dir string, _ int) ([]spi.TreeItem, error) {
	return f[dir], nil
}
func (f fakeTree) Walk(context.Context, string, spi.ScanLimits, []string, func(spi.Entry) error) (bool, error) {
	return true, nil
}
func (f fakeTree) Lstat(string) (spi.Entry, error) { return spi.Entry{}, nil }

type fakeDiscoverer struct {
	kind  spi.RuntimeKind
	state string
	cs    []spi.Candidate
}

func (f fakeDiscoverer) Kind() spi.RuntimeKind { return f.kind }
func (f fakeDiscoverer) Probe(context.Context) spi.RuntimeStatus {
	return spi.RuntimeStatus{Kind: f.kind, State: f.state}
}
func (f fakeDiscoverer) Discover(context.Context) ([]spi.Candidate, error) { return f.cs, nil }

type fakeDiscoverers []spi.Discoverer

func (f fakeDiscoverers) Discoverers() []spi.Discoverer { return f }

func item(root, rel string) spi.TreeItem {
	return spi.TreeItem{Rel: rel, Path: "/r/" + root + "/" + rel, IsDir: true}
}

func workloadCandidate(ns, kind, name string, anchors ...string) spi.Candidate {
	return spi.Candidate{Source: spi.SourceWorkload, Anchors: anchors,
		Ref: spi.Ref{Kind: spi.RuntimeKube, Kube: &spi.KubeRef{Namespace: ns, Kind: kind, Name: name}}}
}

// monitorWith builds a monitor over the builtin root /r/services with
// the given services, entries and runtime discoverers.
func monitorWith(svcs []machine.Service, entries []spi.TreeItem, ds ...spi.Discoverer) *Module {
	l := layout.Layout{Root: "/r"}
	return &Module{Env: module.Env{Layout: l}, Services: fakeServices(svcs),
		Roots:   fakeRoots{layout.NewCatalog(layout.DefaultRoots(l))},
		Scanner: fakeTree{"/r/services": entries, "/r": nil}, Runtimes: fakeDiscoverers(ds)}
}

func objectsByName(m *Module) map[string]discovery.ObjectVerdict {
	out := map[string]discovery.ObjectVerdict{}
	for _, o := range m.objects {
		out[o.Qualified()] = o
	}
	return out
}

// A scan lists the Kubernetes workloads the kube runtime discovers
// beside Docker's objects: a workload a service names is claimed (R6),
// a new one is pending, and the directory a new one anchors is
// explained by it (R4), named by the workload's runtime-qualified name.
func TestScanListsKubeWorkloads(t *testing.T) {
	ctx := context.Background()
	kube := fakeDiscoverer{kind: spi.RuntimeKube, state: spi.RuntimeReady, cs: []spi.Candidate{
		workloadCandidate("apps", "deployment", "shop", "/r/services/shop-data"),
		workloadCandidate("apps", "statefulset", "blog", "/r/services/blog-data"),
	}}
	docker := fakeDiscoverer{kind: spi.RuntimeDocker, state: spi.RuntimeReady, cs: []spi.Candidate{
		{Source: spi.SourceContainer, Ref: spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: "redis"}}, Docker: &spi.DockerCandidate{}},
	}}
	units := fakeDiscoverer{kind: spi.RuntimeSystemd, state: spi.RuntimeReady, cs: []spi.Candidate{
		{Source: spi.SourceUnit, Ref: spi.Ref{Kind: spi.RuntimeSystemd, Systemd: &spi.SystemdRef{Unit: "cron.service"}}},
	}}
	m := monitorWith([]machine.Service{{Name: "shop", Origin: runtimes.OriginRegistered,
		Ref: machine.Ref{Kind: runtimes.Kube, Kube: &machine.KubeRef{Namespace: "apps", Kind: "deployment", Name: "shop"}}}},
		[]spi.TreeItem{item("services", "shop-data"), item("services", "blog-data"), item("services", "stray")}, kube, docker, units)
	recs, _ := m.services(ctx)
	res, err := m.resolve(ctx, recs, discovery.Everything())
	if err != nil {
		t.Fatal(err)
	}
	o := objectsByName(m)
	if len(o) != 3 {
		t.Fatalf("objects: %+v", m.objects)
	}
	if x := o["kube:apps/deployment/shop"]; x.Rule != discovery.RuleClaimed || x.Service != "shop" {
		t.Errorf("managed workload: %+v", x)
	}
	if x := o["kube:apps/statefulset/blog"]; x.Rule != discovery.RulePending || len(x.Anchors) != 1 {
		t.Errorf("new workload: %+v", x)
	}
	if x := o["docker:container/redis"]; x.Rule != discovery.RulePending {
		t.Errorf("container: %+v", x)
	}
	items := map[string]string{}
	expl := map[string]string{}
	for _, it := range res.items {
		items[it.Path] = string(it.Category)
		expl[it.Path] = it.Object
	}
	if items["/r/services/blog-data"] != "explained" || expl["/r/services/blog-data"] != "kube:apps/statefulset/blog" {
		t.Errorf("blog-data: %s %s", items["/r/services/blog-data"], expl["/r/services/blog-data"])
	}
	if items["/r/services/stray"] != "unregistered" {
		t.Errorf("stray: %s", items["/r/services/stray"])
	}
}

// A scan scoped to the docker runtime lists no Kubernetes workload; a
// kube runtime that is not ready lists none either.
func TestScanKubeWorkloadsScopeAndReadiness(t *testing.T) {
	ctx := context.Background()
	cs := []spi.Candidate{workloadCandidate("apps", "deployment", "blog")}
	m := monitorWith(nil, nil, fakeDiscoverer{kind: spi.RuntimeKube, state: spi.RuntimeReady, cs: cs})
	if got := m.objectsSeen(ctx, discovery.Scope{Runtimes: []string{runtimes.Docker}}); len(got) != 0 {
		t.Errorf("docker scope: %+v", got)
	}
	if got := m.objectsSeen(ctx, discovery.Scope{Runtimes: []string{runtimes.Kube}}); len(got) != 1 || got[0].Qualified() != "kube:apps/deployment/blog" {
		t.Errorf("kube scope: %+v", got)
	}
	m = monitorWith(nil, nil, fakeDiscoverer{kind: spi.RuntimeKube, state: spi.RuntimeUnreachable, cs: cs})
	if got := m.objectsSeen(ctx, discovery.Everything()); len(got) != 0 {
		t.Errorf("unreachable kube: %+v", got)
	}
}
