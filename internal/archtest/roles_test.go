package archtest

import (
	"slices"
	"testing"

	dwiring "github.com/A1rcreach/AirCLI-CTL/internal/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// opClasses is the class of every operation a role's rules can name: the
// host agent's (as it reports them over the link) and the control plane's.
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
	app, err := wiring.Build(wiring.Deps{LoginDecoy: "archtest"})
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
		if err := policy.CheckRules(classes, []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{op}}}); err == nil {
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

// TestMemberTemplateIsTheRoleReads: the managed template of role member is
// the explicit list of every public read of the operation table, and
// nothing else.
func TestMemberTemplateIsTheRoleReads(t *testing.T) {
	var reads []string
	for op, c := range opClasses(t) {
		if c == policy.RoleRead {
			reads = append(reads, op)
		}
	}
	slices.Sort(reads)
	f := policy.MemberTemplate()
	if len(f) != 1 || !f[0].Selector.Empty() || !slices.Equal(f[0].Ops, reads) {
		t.Fatalf("managed template of user %+v, public reads %v", f, reads)
	}
}

// opsOf is the operations of a class, sorted.
func opsOf(classes map[string]policy.Class, want ...policy.Class) []string {
	var out []string
	for op, c := range classes {
		if slices.Contains(want, c) {
			out = append(out, op)
		}
	}
	slices.Sort(out)
	return out
}

// wildcards are the wildcards a stored rule could carry that match op
// ("a.*" and "a.b.*" for "a.b.c").
func wildcards(op string) []string {
	var out []string
	for i := range op {
		if op[i] == '.' {
			out = append(out, op[:i]+".*")
		}
	}
	return out
}

// TestAdminOnlyNeverInNonAdminRole: no admin-only (or owner-or-admin)
// operation can be put into a role, by name or wildcard, with or without
// a selector; and even a stored version that names one (written past the
// check) never grants it: the class decides first.
func TestAdminOnlyNeverInNonAdminRole(t *testing.T) {
	classes := opClasses(t)
	ops := opsOf(classes, policy.AdminOnly, policy.OwnerOrAdmin)
	if len(ops) == 0 {
		t.Fatal("no admin-only operation in the table")
	}
	for _, op := range ops {
		neverGranted(t, classes, op)
	}
}

// TestInternalNeverInAnyRole: the control plane's internal operations
// (internal: sent by the control service itself) are part of no role, user
// included, and a forged version naming one grants nothing.
func TestInternalNeverInAnyRole(t *testing.T) {
	classes := opClasses(t)
	ops := opsOf(classes, policy.Internal)
	if len(ops) == 0 {
		t.Fatal("no internal operation in the table")
	}
	for _, op := range ops {
		neverGranted(t, classes, op)
		for _, r := range policy.MemberTemplate() {
			if r.CoversOp(op) {
				t.Errorf("the member template covers %s", op)
			}
		}
	}
}

func neverGranted(t *testing.T, classes map[string]policy.Class, op string) {
	t.Helper()
	sel := policy.Selector{Attrs: map[string][]string{"name": {"web"}}}
	for _, r := range []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{op}}, {Effect: policy.EffectAllow, Ops: []string{op}, Selector: sel}} {
		if err := policy.CheckRules(classes, []policy.Rule{r}); err == nil {
			t.Errorf("%s (class %s) can be part of a role: %+v", op, classes[op], r)
		}
	}
	forged := []policy.Rule{{Effect: policy.EffectAllow, Ops: append([]string{op}, wildcards(op)...)}}
	vs := []policy.Version{{Role: "forged", Version: 1, Rules: forged}}
	res := policy.Resource{Kind: policy.Service, Name: "web", Service: &policy.Facts{Name: "web", Home: "plain", Plain: true}}
	d, _ := policy.Evaluate(policy.Request{Subject: policy.Subject{User: "bob", Roles: []string{"forged"}}, Op: op, Class: classes[op], Resource: res}, policy.RoleGrants(vs))
	if d.Allow {
		t.Errorf("a stored rule granted %s (class %s): %+v", op, classes[op], d)
	}
}
