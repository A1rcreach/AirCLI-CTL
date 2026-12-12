package archtest

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// TestSelfOpsNeverInRoles: no operation of class self can be put into a
// role, by name or by a wildcard, checked by the policy layer over the
// control plane's whole operation table.
func TestSelfOpsNeverInRoles(t *testing.T) {
	app, err := wiring.Build(wiring.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	classes := map[string]policy.Class{}
	for op, def := range app.Dispatcher.Ops {
		classes[string(op)] = def.Class
	}
	n := 0
	for op, c := range classes {
		if c != policy.Self {
			continue
		}
		n++
		if err := policy.CheckDelegable(classes, op); err == nil {
			t.Errorf("self operation %s can be permitted to a role", op)
		}
		if c.Delegable() {
			t.Errorf("class self is delegable")
		}
	}
	if n == 0 {
		t.Fatal("no self operation in the table")
	}
}
