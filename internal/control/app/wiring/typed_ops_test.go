package wiring

import (
	"reflect"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/service"
)

// TestTypedOpParamsMatchAPISpec verifies two invariants:
//  1. Every registered control-plane OpDef that declares ParamsType matches
//     reflect.TypeOf(api.Ops[op].New()) exactly.
//  2. Every OpDef in the migrated core modules (backup, notify, service)
//     declares ParamsType via module.Typed / TypedHandler.
func TestTypedOpParamsMatchAPISpec(t *testing.T) {
	app, err := Build(Deps{LoginDecoy: "test"})
	if err != nil {
		t.Fatal(err)
	}

	var checked int
	for op, def := range app.Dispatcher.Ops {
		if def.ParamsType == nil {
			continue
		}
		spec, ok := api.Ops[op]
		if !ok {
			t.Errorf("op %s registered in dispatcher but missing from api.Ops", op)
			continue
		}
		want := reflect.TypeOf(spec.New())
		if def.ParamsType != want {
			t.Errorf("op %s declares ParamsType %v, but api.Ops[%s].New() returns %v", op, def.ParamsType, op, want)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("expected at least one typed OpDef in dispatcher")
	}

	migrated := []struct {
		name string
		ops  []module.OpDef
	}{
		{"backup", (&backup.Module{}).Ops()},
		{"notify", (&notify.Module{}).Ops()},
		{"service", (&service.Module{}).Ops()},
	}
	for _, m := range migrated {
		if len(m.ops) == 0 {
			t.Fatalf("module %s returned 0 ops", m.name)
		}
		for _, def := range m.ops {
			if def.ParamsType == nil {
				t.Errorf("module %s op %s missing ParamsType (not migrated to module.Typed)", m.name, def.Op)
				continue
			}
			spec, ok := api.Ops[def.Op]
			if !ok {
				t.Errorf("module %s op %s missing from api.Ops", m.name, def.Op)
				continue
			}
			want := reflect.TypeOf(spec.New())
			if def.ParamsType != want {
				t.Errorf("module %s op %s declares ParamsType %v, want %v", m.name, def.Op, def.ParamsType, want)
			}
		}
	}
}
