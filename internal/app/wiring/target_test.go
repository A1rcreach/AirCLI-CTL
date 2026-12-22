package wiring

import (
	"context"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
)

// A definition loads NoResource exactly when the operation table gives
// its operation no target.
func TestTablesTargetFit(t *testing.T) {
	loader := func(context.Context, access.Subject, any) (access.Resource, error) { return access.Resource{}, nil }
	handler := func(*module.Call) (any, error) { return nil, nil }
	var some, none api.Op
	for op, spec := range api.Ops {
		if op.Control() || api.Ops[op].Confirm != api.ConfirmNone {
			continue
		}
		if spec.Resource.Of() == api.ResourceNone {
			none = op
		} else {
			some = op
		}
	}
	_, err := tables([]module.OpDef{
		{Op: some, Meta: access.OpMeta{Mode: access.ModeAuthorized}, Effect: module.Read, Resource: module.NoResource, Handler: handler},
		{Op: none, Meta: access.OpMeta{Mode: access.ModeAuthorized}, Effect: module.Read, Resource: loader, Handler: handler},
	})
	if err == nil {
		t.Fatal("tables accepted misfitting loaders")
	}
	for _, want := range []string{"resource loader does not fit target " + string(api.Ops[some].Resource.Of()) + ": " + string(some),
		"resource loader does not fit target none: " + string(none)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("no %q in %v", want, err)
		}
	}
}

// Every daemon operation declares its result type in the operation table
// (the dispatcher holds results to it).
func TestTablesResultType(t *testing.T) {
	spec := api.Ops[api.OpSystemHealth]
	defer func() { api.Ops[api.OpSystemHealth] = spec }()
	bare := spec
	bare.Result = nil
	api.Ops[api.OpSystemHealth] = bare
	if _, err := tables(); err == nil || !strings.Contains(err.Error(), "no result type: "+string(api.OpSystemHealth)) {
		t.Fatalf("tables accepted an operation without a result type: %v", err)
	}
}
