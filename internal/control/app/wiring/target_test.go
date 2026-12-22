package wiring

import (
	"context"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

// A definition loads NoResource exactly when the operation table gives
// its operation no target.
func TestCompleteTargetFit(t *testing.T) {
	loader := func(context.Context, module.Caller, any) (module.Resource, error) { return module.Resource{}, nil }
	err := complete(map[api.Op]module.OpDef{
		api.OpIdentitySessionRevoke: {Op: api.OpIdentitySessionRevoke, Resource: module.NoResource},
		api.OpAccessCheck:           {Op: api.OpAccessCheck, Resource: loader},
	})
	if err == nil {
		t.Fatal("complete accepted misfitting definitions")
	}
	for _, want := range []string{"resource loader does not fit target session: " + string(api.OpIdentitySessionRevoke),
		"resource loader does not fit target none: " + string(api.OpAccessCheck)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("no %q in %v", want, err)
		}
	}
}

// Every control-plane operation declares its result type in the
// operation table (the dispatcher holds results to it).
func TestCompleteResultType(t *testing.T) {
	spec := api.Ops[api.OpAccessCheck]
	defer func() { api.Ops[api.OpAccessCheck] = spec }()
	bare := spec
	bare.Result = nil
	api.Ops[api.OpAccessCheck] = bare
	if err := complete(map[api.Op]module.OpDef{}); err == nil || !strings.Contains(err.Error(), "no result type: "+string(api.OpAccessCheck)) {
		t.Fatalf("complete accepted an operation without a result type: %v", err)
	}
}
