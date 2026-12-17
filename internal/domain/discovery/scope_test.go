package discovery

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
)

// The zero scope is the managed roots; named roots may be watched ones;
// a path keeps roots and entries on its line; runtimes filter objects;
// a scope naming what is not there is refused.
func TestScope(t *testing.T) {
	apps := layout.ServiceRoot{Name: "apps", Path: "/aircreach/apps", Mode: layout.RootManaged}
	opt := layout.ServiceRoot{Name: "opt", Path: "/opt", Mode: layout.RootWatch}
	roots := []layout.ServiceRoot{apps, opt}
	var zero Scope
	if !zero.Root(apps) || zero.Root(opt) || !Everything().Root(opt) {
		t.Fatal("zero scope is the managed roots; everything is all")
	}
	if s := (Scope{Roots: []string{"opt"}}); s.Root(apps) || !s.Root(opt) {
		t.Fatal("named roots")
	}
	s := Scope{Path: "/aircreach/apps/shop"}
	if !s.Root(apps) || !s.Covers("/aircreach/apps/shop/data") || s.Covers("/aircreach/apps/blog") || !s.Covers("/aircreach/apps") {
		t.Fatal("path line")
	}
	if r := (Scope{Runtimes: []string{"docker"}}); !r.Runtime("docker") || r.Runtime("systemd") || !zero.Runtime("systemd") {
		t.Fatal("runtimes")
	}
	for _, bad := range []Scope{{Roots: []string{"nope"}}, {Runtimes: []string{"vm"}}, {Path: "rel"}, {Path: "/a/../b"}, {All: true, Path: "/x"}} {
		if bad.Check(roots) == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if zero.Check(roots) != nil || Everything().Check(roots) != nil {
		t.Fatal("valid scopes refused")
	}
}
