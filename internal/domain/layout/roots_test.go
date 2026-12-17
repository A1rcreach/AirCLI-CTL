package layout

import (
	"strings"
	"testing"
)

func fresh() (Layout, []ServiceRoot) {
	l := Layout{Root: "/r"}
	return l, DefaultRoots(l)
}

// A fresh install has one root: managed, the default, builtin.
func TestDefaultRoots(t *testing.T) {
	l, rs := fresh()
	if len(rs) != 1 || !rs[0].Default || !rs[0].Builtin || rs[0].Mode != RootManaged || rs[0].Path != "/r/services" {
		t.Fatalf("%+v", rs)
	}
	if err := l.CheckRoots(rs); err != nil {
		t.Fatal(err)
	}
}

// Several managed roots, one of them the default, at paths of their own
// below the install root; exactly one default, a managed one.
func TestCheckRootsDefaultAndPaths(t *testing.T) {
	l, rs := fresh()
	rs[0].Default = false
	apps := l.Normalize(ServiceRoot{Name: "apps", Path: "/r/teams/apps", Pattern: PatternGroup, Mode: RootManaged, Default: true})
	agents := l.Normalize(ServiceRoot{Name: "agents", Mode: RootManaged})
	srv := l.Normalize(ServiceRoot{Name: "srv", Path: "/srv", Mode: RootWatch})
	all := append(rs, apps, agents, srv)
	if err := l.CheckRoots(all); err != nil {
		t.Fatal(err)
	}
	if agents.Path != "/r/agents" {
		t.Fatal(agents.Path)
	}
	for name, mut := range map[string]func([]ServiceRoot){
		"no default":        func(x []ServiceRoot) { x[1].Default = false },
		"two defaults":      func(x []ServiceRoot) { x[0].Default = true },
		"watch default":     func(x []ServiceRoot) { x[1].Default, x[3].Default = false, true },
		"managed elsewhere": func(x []ServiceRoot) { x[1].Path = "/opt/apps" },
		"builtin watched":   func(x []ServiceRoot) { x[0].Mode = RootWatch },
		"overlap":           func(x []ServiceRoot) { x[2].Path = "/r/teams/apps/x" },
		"inside .airctl":    func(x []ServiceRoot) { x[2].Path = "/r/.airctl/x" },
		"the install root":  func(x []ServiceRoot) { x[3].Path = "/r" },
	} {
		x := append([]ServiceRoot(nil), all...)
		mut(x)
		if err := l.CheckRoots(x); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A builtin root stays, builtin, at its path; no other becomes builtin.
func TestCheckChange(t *testing.T) {
	_, old := fresh()
	next := append([]ServiceRoot(nil), old...)
	next[0].Pattern = PatternGroup // its layout may change (the module refuses it while a service lives there)
	if err := CheckChange(old, next); err != nil {
		t.Fatal(err)
	}
	if err := CheckChange(old, nil); err == nil || !strings.Contains(err.Error(), "cannot be removed") {
		t.Fatal(err)
	}
	moved := append([]ServiceRoot(nil), old...)
	moved[0].Path = "/r/elsewhere"
	if err := CheckChange(old, moved); err == nil {
		t.Fatal("the builtin root moved")
	}
	forged := append(append([]ServiceRoot(nil), old...), ServiceRoot{Name: "apps", Builtin: true})
	if err := CheckChange(old, forged); err == nil {
		t.Fatal("a new root became builtin")
	}
}

// The catalog places a service directory by the root's own path and
// pattern, answers the default and never invents a root.
func TestCatalog(t *testing.T) {
	l, rs := fresh()
	rs[0].Default = false
	rs = append(rs, l.Normalize(ServiceRoot{Name: "apps", Path: "/r/teams/apps", Pattern: PatternGroup, Mode: RootManaged, Default: true}),
		l.Normalize(ServiceRoot{Name: "srv", Path: "/srv", Mode: RootWatch}))
	c := NewCatalog(rs)
	if d, ok := c.Default(); !ok || d.Name != "apps" {
		t.Fatal(d)
	}
	if d, err := c.ServiceDir("apps", "blue", "web"); err != nil || d != "/r/teams/apps/blue/web" {
		t.Fatal(d, err)
	}
	if _, err := c.ServiceDir("apps", "", "web"); err == nil {
		t.Fatal("a group level is missing")
	}
	if _, err := c.ServiceDir("srv", "", "web"); err == nil {
		t.Fatal("a watch root holds no service")
	}
	if _, err := c.ServiceDir("nope", "", "web"); err == nil {
		t.Fatal("an unknown root")
	}
	if d, err := c.ServiceDir("", "", "web"); err != nil || d != "" {
		t.Fatal(d, err)
	}
	if _, ok := NewCatalog(nil).Default(); ok {
		t.Fatal("an empty catalog has no default")
	}
	got := c.Roots()
	got[0].Ignore[0] = "x"
	if c.Roots()[0].Ignore[0] == "x" {
		t.Fatal("the catalog shares its roots")
	}
}
