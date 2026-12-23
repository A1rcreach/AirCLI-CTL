package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

// An admin adds a managed root at a path of its own and makes it the
// default: a new service without a home lands there (its group level
// included), on both planes' one computation of the directory; the
// builtin root stays protected and a root holding a service stays.
func TestServiceRootsDefaultAndCustomPath(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	st := dockerState()
	st.Images = append(st.Images, fakedocker.Image{ID: "sha256:" + strings.Repeat("d", 64), Tags: []string{"redis:7"}, Size: 1 << 20, Created: 1796000000})
	w.StartDocker(st, fakedocker.Options{})
	var cfg api.DiscoveryConfigResult
	w.Must("alice", api.OpServiceDiscoveryConfigGet, api.Empty{}, &cfg)
	if len(cfg.Roots) != 1 || !cfg.Roots[0].Default || !cfg.Roots[0].Builtin || cfg.Roots[0].Name != "services" {
		t.Fatalf("fresh roots %+v", cfg.Roots)
	}
	builtin := cfg.Roots[0]
	builtin.Default = false
	apps := api.ServiceRoot{Name: "apps", Path: world.Root + "/teams/apps", Pattern: "{group}/{service}", Mode: "managed", MonitorDefault: true, Default: true}
	w.Must("alice", api.OpServiceDiscoveryConfigSet, api.DiscoveryConfigParams{Roots: []api.ServiceRoot{builtin, apps}}, &cfg)
	if i := slices.IndexFunc(cfg.Roots, func(r api.ServiceRoot) bool { return r.Default }); i < 0 || cfg.Roots[i].Name != "apps" || cfg.Roots[i].Builtin {
		t.Fatalf("roots %+v", cfg.Roots)
	}
	if d := defaultRoot(t, w); d != "apps" {
		t.Fatalf("default root %q", d)
	}

	var list api.ServiceTemplateListResult
	w.Must("bob", api.OpServiceTemplateList, api.Empty{}, &list)
	var spec api.ServiceSpec
	for _, tpl := range list.Templates {
		if tpl.ID == "redis" {
			spec = tpl.Spec
		}
	}
	spec.Name, spec.Group = "cache", "blue"
	w.Must("alice", api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: spec}, nil)
	var show api.ServiceShowResult
	w.Must("alice", api.OpServiceShow, api.NameParams{Name: "cache"}, &show)
	if show.Spec.Home != "apps" {
		t.Fatalf("home %q", show.Spec.Home)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "cache"}, nil)
	c, ok := w.Docker.ContainerByName("cache")
	if !ok || !slices.ContainsFunc(c.Mounts, func(m fakedocker.Mount) bool { return m.Source == world.Root+"/teams/apps/blue/cache/data" }) {
		t.Fatalf("container %+v", c)
	}
	if _, err := w.Files.Stat(world.Root + "/teams/apps/blue/cache"); err != nil {
		t.Fatalf("service directory: %v", err)
	}

	if err := w.As("alice", api.OpServiceDiscoveryConfigSet, api.DiscoveryConfigParams{Roots: []api.ServiceRoot{apps}}, nil); err == nil {
		t.Fatal("the builtin root was removed")
	}
	builtin.Default, apps.Default = true, false
	apps.Path = world.Root + "/teams/other"
	if err := w.As("alice", api.OpServiceDiscoveryConfigSet, api.DiscoveryConfigParams{Roots: []api.ServiceRoot{builtin, apps}}, nil); err == nil {
		t.Fatal("a root holding a service moved")
	}
	apps.Path = world.Root + "/teams/apps"
	w.Must("alice", api.OpServiceDiscoveryConfigSet, api.DiscoveryConfigParams{Roots: []api.ServiceRoot{builtin, apps}}, &cfg)
	if d := defaultRoot(t, w); d != "services" {
		t.Fatalf("default root back: %q", d)
	}
}

// defaultRoot is the default root the host agent reports now (state.roots).
func defaultRoot(t *testing.T, w *world.World) string {
	t.Helper()
	var rs api.StateRootsResult
	if err := w.Daemon(api.OpStateRoots, api.Empty{}, &rs); err != nil {
		t.Fatal(err)
	}
	for _, r := range rs.Roots {
		if r.Default {
			return r.Name
		}
	}
	return ""
}

// The control service reads the service roots live: once it has read the
// machine layout (a first service), an admin adds a root, makes another
// the default and switches back, and every next create lands by the roots
// as they are now, without restarting anything.
func TestServiceRootsLiveWithoutRestart(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.StartDocker(dockerState(), fakedocker.Options{})
	var list api.ServiceTemplateListResult
	w.Must("bob", api.OpServiceTemplateList, api.Empty{}, &list)
	var tpl api.ServiceSpec
	for _, x := range list.Templates {
		if x.ID == "redis" {
			tpl = x.Spec
		}
	}
	create := func(name, home string) string {
		t.Helper()
		spec := tpl
		spec.Name, spec.Home, spec.Group = name, home, ""
		w.Must("alice", api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: spec}, nil)
		var show api.ServiceShowResult
		w.Must("alice", api.OpServiceShow, api.NameParams{Name: name}, &show)
		return show.Spec.Home
	}
	if h := create("first", ""); h != "services" {
		t.Fatalf("first home %q", h)
	}

	var cfg api.DiscoveryConfigResult
	w.Must("alice", api.OpServiceDiscoveryConfigGet, api.Empty{}, &cfg)
	builtin := cfg.Roots[0]
	builtin.Default = false
	apps := api.ServiceRoot{Name: "apps", Path: world.Root + "/apps", Pattern: "{service}", Mode: "managed", Default: true}
	w.Must("alice", api.OpServiceDiscoveryConfigSet, api.DiscoveryConfigParams{Roots: []api.ServiceRoot{builtin, apps}}, &cfg)
	if h := create("second", ""); h != "apps" {
		t.Fatalf("after the default moved, second home %q", h)
	}

	extra := api.ServiceRoot{Name: "extra", Path: world.Root + "/extra", Pattern: "{service}", Mode: "managed"}
	w.Must("alice", api.OpServiceDiscoveryConfigSet, api.DiscoveryConfigParams{Roots: []api.ServiceRoot{builtin, apps, extra}}, &cfg)
	if h := create("third", "extra"); h != "extra" {
		t.Fatalf("in a new root, third home %q", h)
	}

	builtin.Default, apps.Default = true, false
	w.Must("alice", api.OpServiceDiscoveryConfigSet, api.DiscoveryConfigParams{Roots: []api.ServiceRoot{builtin, apps, extra}}, &cfg)
	if h := create("fourth", ""); h != "services" {
		t.Fatalf("after the default moved back, fourth home %q", h)
	}
}
