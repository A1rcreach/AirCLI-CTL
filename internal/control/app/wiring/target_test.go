package wiring

import (
	"context"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// A definition loads NoResource exactly when the operation table gives
// its operation no target.
func TestCompleteTargetFit(t *testing.T) {
	loader := func(context.Context, module.Caller, any) (policy.Resource, error) { return policy.Resource{}, nil }
	err := complete(map[api.Op]module.OpDef{
		api.OpIdentitySessionRevoke: {Op: api.OpIdentitySessionRevoke, Resource: module.NoResource},
		api.OpPolicyCheck:           {Op: api.OpPolicyCheck, Resource: loader},
	})
	if err == nil {
		t.Fatal("complete accepted misfitting definitions")
	}
	for _, want := range []string{"resource loader does not fit target session: " + string(api.OpIdentitySessionRevoke),
		"resource loader does not fit target none: " + string(api.OpPolicyCheck)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("no %q in %v", want, err)
		}
	}
}
