package runtimes

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

func TestRuntimeOpsDeclareHostCap(t *testing.T) {
	m := &Module{}
	ops := make(map[api.Op]module.OpDef)
	for _, def := range m.Ops() {
		ops[def.Op] = def
	}
	if ops[api.OpRuntimeList].HostCap != nil {
		t.Fatal("runtime.list must not declare HostCap")
	}
	if ops[api.OpRuntimeStart].HostCap != nil {
		t.Fatal("runtime.start must not declare HostCap")
	}
	inv := ops[api.OpRuntimeDockerInventory]
	if inv.HostCap == nil {
		t.Fatal("runtime.docker.inventory must declare HostCap")
	}
	kind, err := inv.HostCap(context.Background(), &module.Call{})
	if err != nil || kind != runtimes.Docker {
		t.Fatalf("runtime.docker.inventory HostCap = (%q, %v), want (%q, nil)", kind, err, runtimes.Docker)
	}
	for _, d := range api.Extensions {
		if d.PlanOnly || d.Scope != api.ExtScopeRuntime {
			continue
		}
		def, ok := ops[d.Op()]
		if !ok {
			t.Fatalf("missing runtime ext op %s", d.Op())
		}
		if def.HostCap == nil {
			t.Fatalf("runtime ext op %s must declare HostCap", d.Op())
		}
		k, err := def.HostCap(context.Background(), &module.Call{})
		if err != nil || k != d.Runtime {
			t.Fatalf("runtime ext op %s HostCap = (%q, %v), want (%q, nil)", d.Op(), k, err, d.Runtime)
		}
	}
}
