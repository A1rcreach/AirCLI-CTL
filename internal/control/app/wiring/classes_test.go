package wiring

import (
	"context"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// TestAllOpsHaveAuthorizationClass verifies that every operation in api.Ops
// resolves cleanly through both Dispatcher.ClassOf and classes.OpMetas, that
// Build fails fast at startup when any daemon op lacks a valid contract class,
// while Inspect remains usable for tools/apigen bootstrapping.
func TestAllOpsHaveAuthorizationClass(t *testing.T) {
	app, err := Build(Deps{LoginDecoy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	cls := &classes{ops: app.Dispatcher.Ops}
	metas, err := cls.OpMetas(context.Background())
	if err != nil {
		t.Fatalf("OpMetas failed: %v", err)
	}
	for op := range api.Ops {
		if _, err := app.Dispatcher.ClassOf(op); err != nil {
			t.Errorf("ClassOf(%s): %v", op, err)
		}
		if _, ok := metas[string(op)]; !ok {
			t.Errorf("OpMetas missing %s", op)
		}
	}
	// Verify fail-fast startup and fail-closed OpMetas on a missing daemon contract class,
	// while Inspect still allows apigen to regenerate opclass_gen.go.
	orig := api.Ops[api.OpStateTarget]
	bad := orig
	bad.Class = api.OpMeta{}
	api.Ops[api.OpStateTarget] = bad
	defer func() { api.Ops[api.OpStateTarget] = orig }()

	if _, err := Build(Deps{LoginDecoy: "test"}); err == nil || !strings.Contains(err.Error(), string(api.OpStateTarget)) {
		t.Fatalf("Build must fail fast when a daemon op has empty class, got: %v", err)
	}
	if _, err := Inspect(); err != nil {
		t.Fatalf("Inspect must succeed during apigen bootstrap when daemon class is absent: %v", err)
	}
	if _, err := cls.OpMetas(context.Background()); err == nil {
		t.Fatal("OpMetas must fail closed when a non-control op has empty class")
	}
}
