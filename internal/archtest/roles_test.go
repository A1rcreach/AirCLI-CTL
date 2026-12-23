package archtest

import (
	"slices"
	"testing"

	dwiring "github.com/A1rcreach/AirCLI-CTL/internal/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// opMetas returns the orthogonal api.OpMeta of every operation a role's rules can
// name: both the host agent's and the control plane's.
func opMetas(t *testing.T) map[string]api.OpMeta {
	t.Helper()
	daemon, err := dwiring.Build(dwiring.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	metas := map[string]api.OpMeta{}
	for op, def := range daemon.Ops {
		metas[string(op)] = api.OpMeta{
			Mode:          def.Meta.Mode.String(),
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
		if m.Mode != api.ModeSelf {
			continue
		}
		n++
		if err := authz.CheckRules(metas, []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{op}, Fields: dpol.AllFields()}}, nil); err == nil {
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
	f := authz.MemberTemplate()
	if err := authz.CheckRules(metas, f, nil); err != nil {
		t.Fatalf("member template invalid: %v", err)
	}
	for _, r := range f {
		for _, op := range r.Actions {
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

func opsOf(metas map[string]api.OpMeta, mode string) []string {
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
	ops := opsOf(metas, api.ModeAuthorized)
	if len(ops) == 0 {
		t.Fatal("no authorized operation in the table")
	}
	for _, op := range ops {
		if err := authz.CheckRules(metas, []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{op}, Fields: dpol.AllFields()}}, nil); err != nil {
			t.Errorf("%s cannot be part of a role: %v", op, err)
		}
	}
}

// TestExplicitOnlyNotMatchedByWildcard: ExplicitOnly ops are NEVER matched by
// a prefix wildcard in air-kit's real matcher.
func TestExplicitOnlyNotMatchedByWildcard(t *testing.T) {
	metas := opMetas(t)
	n := 0
	for op, m := range metas {
		if !m.ExplicitOnly {
			continue
		}
		n++
		for _, wc := range wildcards(op) {
			if authz.RuleMatchesOp(wc, op, true) {
				t.Errorf("ExplicitOnly op %s must not be matched by wildcard %s", op, wc)
			}
		}
		if !authz.RuleMatchesOp(op, op, true) {
			t.Errorf("ExplicitOnly op %s must still match its exact name", op)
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
	for _, r := range authz.AdminTemplate(metas) {
		got = append(got, r.Actions...)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("admin template %v, delegable %v", got, want)
	}
	if err := authz.CheckRules(metas, authz.AdminTemplate(metas), nil); err != nil {
		t.Fatalf("admin template failed CheckRules: %v", err)
	}
}

// TestInternalNeverInAnyRole: internal operations are part of no role.
func TestInternalNeverInAnyRole(t *testing.T) {
	metas := opMetas(t)
	ops := opsOf(metas, api.ModeInternal)
	if len(ops) == 0 {
		t.Fatal("no internal operation in the table")
	}
	for _, op := range ops {
		for _, r := range []dpol.Rule{
			{Effect: dpol.EffectAllow, Actions: []string{op}, Fields: dpol.AllFields()},
		} {
			if err := authz.CheckRules(metas, []dpol.Rule{r}, nil); err == nil {
				t.Errorf("%s (mode %s) can be part of a role: %+v", op, metas[op].Mode, r)
			}
		}
		for _, wc := range wildcards(op) {
			if authz.RuleMatchesOp(wc, op, metas[op].ExplicitOnly) {
				t.Logf("note: wildcard %s syntax matches %s; runtime ModeInternal check blocks it", wc, op)
			}
		}
		for _, r := range authz.MemberTemplate() {
			for _, pat := range r.Actions {
				if authz.RuleMatchesOp(pat, op, metas[op].ExplicitOnly) {
					t.Errorf("the member template covers %s via %s", op, pat)
				}
			}
		}
	}
}
