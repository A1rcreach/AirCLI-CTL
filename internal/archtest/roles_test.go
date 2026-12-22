package archtest

import (
	"slices"
	"testing"

	dwiring "github.com/A1rcreach/AirCLI-CTL/internal/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// opMetas returns the orthogonal OpMeta of every operation a role's rules can
// name: both the host agent's and the control plane's.
func opMetas(t *testing.T) map[string]policy.OpMeta {
	t.Helper()
	daemon, err := dwiring.Build(dwiring.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	metas := map[string]policy.OpMeta{}
	for op, def := range daemon.Ops {
		m, ok := policy.ParseAuthMode(def.Meta.Mode.String())
		if !ok {
			t.Fatalf("daemon op %s: auth mode %s", op, def.Meta.Mode)
		}
		metas[string(op)] = policy.OpMeta{
			Mode:          m,
			OwnerRelation: def.Meta.OwnerRelation,
			ExplicitOnly:  def.Meta.ExplicitOnly,
		}
	}
	app, err := wiring.Build(wiring.Deps{LoginDecoy: "archtest"})
	if err != nil {
		t.Fatal(err)
	}
	for op, def := range app.Dispatcher.Ops {
		metas[string(op)] = def.Meta
	}
	return metas
}

// TestSelfOpsNeverInRoles: no operation of ModeSelf can be put into a role's rules.
func TestSelfOpsNeverInRoles(t *testing.T) {
	metas := opMetas(t)
	n := 0
	for op, m := range metas {
		if m.Mode != policy.ModeSelf {
			continue
		}
		n++
		if err := policy.CheckRules(metas, []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{op}}}, nil); err == nil {
			t.Errorf("self operation %s can be part of a role", op)
		}
		if m.Delegable() {
			t.Errorf("ModeSelf is delegable")
		}
	}
	if n == 0 {
		t.Fatal("no self operation in the table")
	}
}

// TestMemberTemplateIsValidAndDelegable: every op in MemberTemplate exists, is
// ModeAuthorized (delegable), and is not ExplicitOnly.
func TestMemberTemplateIsValidAndDelegable(t *testing.T) {
	metas := opMetas(t)
	f := policy.MemberTemplate()
	if err := policy.CheckRules(metas, f, nil); err != nil {
		t.Fatalf("member template invalid: %v", err)
	}
	for _, r := range f {
		for _, op := range r.Ops {
			m, ok := metas[op]
			if !ok || !m.Delegable() {
				t.Errorf("member template op %s is not delegable: %+v", op, m)
			}
			if m.ExplicitOnly {
				t.Errorf("member template op %s should not be ExplicitOnly", op)
			}
		}
	}
}

func opsOf(metas map[string]policy.OpMeta, mode policy.AuthMode) []string {
	var out []string
	for op, m := range metas {
		if m.Mode == mode {
			out = append(out, op)
		}
	}
	slices.Sort(out)
	return out
}

func wildcards(op string) []string {
	var out []string
	for i := range op {
		if op[i] == '.' {
			out = append(out, op[:i]+".*")
		}
	}
	return out
}

// TestAuthorizedOpsMayEnterARole: every ModeAuthorized operation can be written
// into a custom role by exact name.
func TestAuthorizedOpsMayEnterARole(t *testing.T) {
	metas := opMetas(t)
	ops := opsOf(metas, policy.ModeAuthorized)
	if len(ops) == 0 {
		t.Fatal("no authorized operation in the table")
	}
	for _, op := range ops {
		if err := policy.CheckRules(metas, []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{op}}}, nil); err != nil {
			t.Errorf("%s cannot be part of a role: %v", op, err)
		}
	}
}

// TestExplicitOnlyNotMatchedByWildcard: ExplicitOnly ops are rejected when
// matched only via a prefix wildcard.
func TestExplicitOnlyNotMatchedByWildcard(t *testing.T) {
	metas := opMetas(t)
	n := 0
	for op, m := range metas {
		if !m.ExplicitOnly {
			continue
		}
		n++
		for _, wc := range wildcards(op) {
			g := policy.Grant{ID: "g1", Source: policy.GrantDirect, Rules: []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{wc}}}}
			d, _ := policy.Evaluate(policy.Request{
				Subject: policy.Subject{User: "bob"},
				Op:      op,
				Meta:    m,
			}, []policy.Grant{g})
			if d.Allow {
				t.Errorf("ExplicitOnly op %s matched wildcard %s", op, wc)
			}
		}
	}
	if n == 0 {
		t.Fatal("expected at least one ExplicitOnly op")
	}
}

// TestAdminTemplateIsTheDelegableOps: the locked template of role admin covers
// every delegable operation of the operation table.
func TestAdminTemplateIsTheDelegableOps(t *testing.T) {
	metas := opMetas(t)
	var want []string
	for op, m := range metas {
		if m.Delegable() {
			want = append(want, op)
		}
	}
	slices.Sort(want)
	var got []string
	for _, r := range policy.AdminTemplate(metas) {
		got = append(got, r.Ops...)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("admin template %v, delegable %v", got, want)
	}
}

// TestInternalNeverInAnyRole: internal operations are part of no role, and a
// forged grant naming one grants nothing.
func TestInternalNeverInAnyRole(t *testing.T) {
	metas := opMetas(t)
	ops := opsOf(metas, policy.ModeInternal)
	if len(ops) == 0 {
		t.Fatal("no internal operation in the table")
	}
	for _, op := range ops {
		neverGranted(t, metas, op)
		for _, r := range policy.MemberTemplate() {
			if r.CoversOp(op) {
				t.Errorf("the member template covers %s", op)
			}
		}
	}
}

func neverGranted(t *testing.T, metas map[string]policy.OpMeta, op string) {
	t.Helper()
	when := []policy.Cond{policy.EqStr("resource.name", "web")}
	for _, r := range []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{op}}, {Effect: policy.EffectAllow, Ops: []string{op}, When: when}} {
		if err := policy.CheckRules(metas, []policy.Rule{r}, nil); err == nil {
			t.Errorf("%s (mode %s) can be part of a role: %+v", op, metas[op].Mode, r)
		}
	}
	forged := []policy.Rule{{Effect: policy.EffectAllow, Ops: append([]string{op}, wildcards(op)...)}}
	vs := []policy.Version{{Role: "forged", Version: 1, Rules: forged}}
	res := policy.WithAttrs(policy.Service, "web", map[string]string{"kind": policy.Service, "name": "web", "home": "plain", "plain": "true"})
	d, _ := policy.Evaluate(policy.Request{Subject: policy.Subject{User: "bob", Roles: []string{"forged"}}, Op: op, Meta: metas[op], Resource: res}, policy.RoleGrants(vs))
	if d.Allow {
		t.Errorf("a stored rule granted %s (mode %s): %+v", op, metas[op].Mode, d)
	}
}
