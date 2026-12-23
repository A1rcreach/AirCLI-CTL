package wiring

import (
	"reflect"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// TestTypedOpParamsMatchAPISpec verifies that 100% of registered control-plane
// OpDefs declare ParamsType via module.Typed / TypedHandler (or runtime/service
// extension contract registration) and match reflect.TypeOf(api.Ops[op].New())
// exactly, explicitly distinguishing parameterless (*api.Empty) from
// parameterized operations.
func TestTypedOpParamsMatchAPISpec(t *testing.T) {
	app, err := Build(Deps{LoginDecoy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if len(app.Dispatcher.Ops) == 0 {
		t.Fatal("dispatcher registered 0 ops")
	}

	emptyType := reflect.TypeFor[*api.Empty]()
	var emptyOps, paramOps int

	for op, def := range app.Dispatcher.Ops {
		if def.ParamsType == nil {
			t.Errorf("op %s registered in dispatcher without ParamsType (not migrated to module.Typed)", op)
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
			continue
		}
		if def.ParamsType == emptyType {
			emptyOps++
		} else {
			paramOps++
		}
	}

	if emptyOps == 0 || paramOps == 0 {
		t.Fatalf("unexpected op distribution: emptyOps=%d paramOps=%d total=%d", emptyOps, paramOps, len(app.Dispatcher.Ops))
	}
	t.Logf("verified %d/%d registered ops (parameterized=%d, empty=%d)", emptyOps+paramOps, len(app.Dispatcher.Ops), paramOps, emptyOps)
}
