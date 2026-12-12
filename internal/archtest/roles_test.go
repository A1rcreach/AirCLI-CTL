package archtest

import (
	"slices"
	"testing"

	dwiring "github.com/A1rcreach/AirCLI-CTL/internal/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// opClasses is the class of every operation a role's rules can name: the
// daemon's (as it reports them over the link) and the control plane's.
func opClasses(t *testing.T) map[string]policy.Class {
	t.Helper()
	daemon, err := dwiring.Build(dwiring.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	classes := map[string]policy.Class{}
	for op, def := range daemon.Ops {
		c, ok := policy.ParseClass(def.Class.String())
		if !ok {
			t.Fatalf("daemon op %s: class %s", op, def.Class)
		}
		classes[string(op)] = c
	}
	app, err := wiring.Build(wiring.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	for op, def := range app.Dispatcher.Ops {
		classes[string(op)] = def.Class
	}
	return classes
}

// TestSelfOpsNeverInRoles: no operation of class self can be put into a
// role's rules, by name or by a wildcard, checked by the policy layer over
// the control plane's whole operation table.
func TestSelfOpsNeverInRoles(t *testing.T) {
	classes := opClasses(t)
	n := 0
	for op, c := range classes {
		if c != policy.Self {
			continue
		}
		n++
		if err := policy.CheckRules(classes, []policy.Rule{{Ops: []string{op}}}); err == nil {
			t.Errorf("self operation %s can be part of a role", op)
		}
		if c.Delegable() {
			t.Errorf("class self is delegable")
		}
	}
	if n == 0 {
		t.Fatal("no self operation in the table")
	}
}

// TestUserFactoryIsThePublicReads: the factory template of role user is
// the explicit list of every public read of the operation table, and
// nothing else.
func TestUserFactoryIsThePublicReads(t *testing.T) {
	var reads []string
	for op, c := range opClasses(t) {
		if c == policy.PublicRead {
			reads = append(reads, op)
		}
	}
	slices.Sort(reads)
	f := policy.UserFactory()
	if len(f) != 1 || !f[0].Selector.Empty() || !slices.Equal(f[0].Ops, reads) {
		t.Fatalf("factory template of user %+v, public reads %v", f, reads)
	}
}
