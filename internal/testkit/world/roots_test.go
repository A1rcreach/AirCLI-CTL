package world

import (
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
	w := New(t)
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
	apps := api.ServiceRoot{Name: "apps", Path: Root + "/teams/apps", Pattern: "{group}/{service}", Mode: "managed", MonitorDefault: true, Default: true}
	w.Must("alice", api.OpServiceDiscoveryConfigSet, api.DiscoveryConfigParams{Roots: []api.ServiceRoot{builtin, apps}}, &cfg)
	if i := slices.IndexFunc(cfg.Roots, func(r api.ServiceRoot) bool { return r.Default }); i < 0 || cfg.Roots[i].Name != "apps" || cfg.Roots[i].Builtin {
		t.Fatalf("roots %+v", cfg.Roots)
	}
	var host api.StateHostResult
	if err := w.Daemon(api.OpStateHost, api.Empty{}, &host); err != nil {
		t.Fatal(err)
	}
	if host.DefaultHome != "apps" {
		t.Fatalf("default home %q", host.DefaultHome)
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
	if !ok || !slices.ContainsFunc(c.Mounts, func(m fakedocker.Mount) bool { return m.Source == Root+"/teams/apps/blue/cache/data" }) {
		t.Fatalf("container %+v", c)
	}
	if _, err := w.Files.Stat(Root + "/teams/apps/blue/cache"); err != nil {
		t.Fatalf("service directory: %v", err)
	}

	if err := w.As("alice", api.OpServiceDiscoveryConfigSet, api.DiscoveryConfigParams{Roots: []api.ServiceRoot{apps}}, nil); err == nil {
		t.Fatal("the builtin root was removed")
	}
	builtin.Default, apps.Default = true, false
	apps.Path = Root + "/teams/other"
	if err := w.As("alice", api.OpServiceDiscoveryConfigSet, api.DiscoveryConfigParams{Roots: []api.ServiceRoot{builtin, apps}}, nil); err == nil {
		t.Fatal("a root holding a service moved")
	}
	apps.Path = Root + "/teams/apps"
	w.Must("alice", api.OpServiceDiscoveryConfigSet, api.DiscoveryConfigParams{Roots: []api.ServiceRoot{builtin, apps}}, &cfg)
	if err := w.Daemon(api.OpStateHost, api.Empty{}, &host); err != nil || host.DefaultHome != "services" {
		t.Fatalf("default home back: %q %v", host.DefaultHome, err)
	}
}
