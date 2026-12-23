package archtest

import (
	"context"
	"slices"
	"testing"

	kitauthz "github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/authztest"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"

	dwiring "github.com/A1rcreach/AirCLI-CTL/internal/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
)

// opMetas returns the orthogonal ActionMeta of every operation a role's rules can
// name: both the host agent's and the control plane's.
func opMetas(t *testing.T) map[string]schema.ActionMeta {
	t.Helper()
	daemon, err := dwiring.Build(dwiring.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	metas := map[string]schema.ActionMeta{}
	for op, def := range daemon.Ops {
		m, ok := schema.ParseAuthMode(def.Meta.Mode.String())
		if !ok {
			t.Fatalf("daemon op %s: auth mode %s", op, def.Meta.Mode)
		}
		am := schema.ActionMeta{
			Name:         string(op),
			Mode:         m,
			ExplicitOnly: def.Meta.ExplicitOnly,
		}
		if def.Meta.OwnerRelation {
			am.AllowedRelations = []string{"owner"}
		}
		metas[string(op)] = am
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
		if m.Mode != schema.ModeSelf {
			continue
		}
		n++
		if err := authz.CheckRules(metas, []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{op}, Fields: schema.AllFields()}}, nil); err == nil {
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

func opsOf(metas map[string]schema.ActionMeta, mode schema.AuthMode) []string {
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
	ops := opsOf(metas, schema.ModeAuthorized)
	if len(ops) == 0 {
		t.Fatal("no authorized operation in the table")
	}
	for _, op := range ops {
		if err := authz.CheckRules(metas, []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{op}, Fields: schema.AllFields()}}, nil); err != nil {
			t.Errorf("%s cannot be part of a role: %v", op, err)
		}
	}
}

// TestExplicitOnlyNotMatchedByWildcard: ExplicitOnly ops are rejected when
// matched only via a prefix wildcard.
func TestExplicitOnlyNotMatchedByWildcard(t *testing.T) {
	metas := opMetas(t)
	reg, err := authz.BuildRegistry(metas, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for op, m := range metas {
		if !m.ExplicitOnly {
			continue
		}
		n++
		for _, wc := range wildcards(op) {
			store := authztest.NewMemoryStore()
			store.SetPrincipal(spi.PrincipalRecord{ID: "bob", Status: spi.StatusActive})
			store.AddGrant("", "bob", spi.Grant{
				ID:     "g1",
				Source: spi.GrantDirect,
				Rules:  []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{wc}, Fields: schema.AllFields()}},
			})
			eng, err := kitauthz.New(kitauthz.WithRegistry(reg), kitauthz.WithTransactor(store))
			if err != nil {
				t.Fatal(err)
			}
			d := eng.Decide(context.Background(), kitauthz.Subject{ID: "bob"}, kitauthz.Request{Action: op})
			if d.Allowed {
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
	for _, r := range authz.AdminTemplate(metas) {
		got = append(got, r.Actions...)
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
	reg, err := authz.BuildRegistry(metas, nil)
	if err != nil {
		t.Fatal(err)
	}
	ops := opsOf(metas, schema.ModeInternal)
	if len(ops) == 0 {
		t.Fatal("no internal operation in the table")
	}
	for _, op := range ops {
		neverGranted(t, reg, metas, op)
		for _, r := range authz.MemberTemplate() {
			if r.MatchesAction(op, false) {
				t.Errorf("the member template covers %s", op)
			}
		}
	}
}

func neverGranted(t *testing.T, reg *schema.Registry, metas map[string]schema.ActionMeta, op string) {
	t.Helper()
	when := []expr.Cond{expr.Eq("resource.name", "web")}
	for _, r := range []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{op}, Fields: schema.AllFields()}, {Effect: spi.EffectAllow, Actions: []string{op}, When: when, Fields: schema.AllFields()}} {
		if err := authz.CheckRules(metas, []spi.Rule{r}, nil); err == nil {
			t.Errorf("%s (mode %s) can be part of a role: %+v", op, metas[op].Mode, r)
		}
	}
	forged := []spi.Rule{{Effect: spi.EffectAllow, Actions: append([]string{op}, wildcards(op)...), Fields: schema.AllFields()}}
	store := authztest.NewMemoryStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "bob", Status: spi.StatusActive})
	store.SetRole("", "forged", forged...)
	store.AddGrant("", "bob", spi.Grant{ID: "g1", Source: spi.GrantRole, Role: "forged"})
	eng, err := kitauthz.New(kitauthz.WithRegistry(reg), kitauthz.WithTransactor(store))
	if err != nil {
		t.Fatal(err)
	}
	res := module.WithAttrs(module.Service, "web", map[string]string{"kind": module.Service, "name": "web", "home": "plain", "plain": "true"})
	d := eng.Decide(context.Background(), kitauthz.Subject{ID: "bob"}, kitauthz.Request{Action: op, Resource: res.Resource})
	if d.Allowed {
		t.Errorf("a stored rule granted %s (mode %s): %+v", op, metas[op].Mode, d)
	}
}
