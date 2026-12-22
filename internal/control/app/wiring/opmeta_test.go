package wiring

import (
	"context"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// TestAllOpsHaveOpMeta verifies that every operation in api.Ops resolves
// cleanly through both Dispatcher.MetaOf and opMetas.OpMetas, that Build
// fails fast at startup when any daemon op lacks valid contract metadata,
// while Inspect remains usable for tools/apigen bootstrapping.
func TestAllOpsHaveOpMeta(t *testing.T) {
	app, err := Build(Deps{LoginDecoy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	om := &opMetas{ops: app.Dispatcher.Ops}
	metas, err := om.OpMetas(context.Background())
	if err != nil {
		t.Fatalf("OpMetas failed: %v", err)
	}
	for op := range api.Ops {
		if _, err := app.Dispatcher.MetaOf(op); err != nil {
			t.Errorf("MetaOf(%s): %v", op, err)
		}
		if _, ok := metas[string(op)]; !ok {
			t.Errorf("OpMetas missing %s", op)
		}
	}
	// Verify fail-fast startup and fail-closed OpMetas on missing daemon contract metadata,
	// while Inspect still allows apigen to regenerate opmeta_gen.go.
	orig := api.Ops[api.OpStateTarget]
	bad := orig
	bad.Meta = api.OpMeta{}
	api.Ops[api.OpStateTarget] = bad
	defer func() { api.Ops[api.OpStateTarget] = orig }()

	if _, err := Build(Deps{LoginDecoy: "test"}); err == nil || !strings.Contains(err.Error(), string(api.OpStateTarget)) {
		t.Fatalf("Build must fail fast when a daemon op has empty OpMeta, got: %v", err)
	}
	if _, err := Inspect(); err != nil {
		t.Fatalf("Inspect must succeed during apigen bootstrap when daemon OpMeta is absent: %v", err)
	}
	if _, err := om.OpMetas(context.Background()); err == nil {
		t.Fatal("OpMetas must fail closed when a non-control op has empty OpMeta")
	}
}
