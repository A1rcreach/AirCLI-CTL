package policy

import (
	"reflect"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func TestDiffOps(t *testing.T) {
	t.Parallel()
	have := []spi.Rule{{Actions: []string{"a.list", "a.show"}, Fields: schema.AllFields()}}
	want := []spi.Rule{{Actions: []string{"a.show", "a.edit"}, Fields: schema.AllFields()}}
	added, dropped := diffOps(have, want)
	if !reflect.DeepEqual(added, []string{"a.edit"}) || !reflect.DeepEqual(dropped, []string{"a.list"}) {
		t.Fatalf("added=%v dropped=%v", added, dropped)
	}
	a2, d2 := diffOps(want, want)
	if len(a2) != 0 || len(d2) != 0 {
		t.Fatalf("identity: %v %v", a2, d2)
	}
}

func TestRuleFromAPIRoundTrip(t *testing.T) {
	t.Parallel()
	name := "web"
	in := api.RoleRule{
		Ops:    []string{"service.show"},
		Effect: string(spi.EffectAllow),
		When: []api.Cond{{
			All: []api.Cond{{
				Eq: &api.Cmp{
					Left:  api.Expr{Ref: "resource.name"},
					Right: api.Expr{Str: &name},
				},
			}},
		}},
		Fields: api.SomeFields("name", "ports"),
	}
	rule := ruleFromAPI(in)
	if len(rule.Actions) != 1 || rule.Actions[0] != "service.show" {
		t.Fatalf("actions: %#v", rule.Actions)
	}
	if rule.Effect != spi.EffectAllow {
		t.Fatalf("effect %v", rule.Effect)
	}
	if len(rule.When) != 1 || rule.When[0].All[0].Eq == nil || rule.When[0].All[0].Eq.Left.Ref != "resource.name" {
		t.Fatalf("when: %#v", rule.When)
	}
	back := rulesAPI([]spi.Rule{rule})
	if len(back) != 1 || back[0].Ops[0] != "service.show" || !back[0].Fields.Equal(api.SomeFields("name", "ports")) {
		t.Fatalf("back: %#v", back)
	}
	deny := ruleFromAPI(api.RoleRule{Ops: []string{"x"}, Effect: string(spi.EffectDeny), Fields: api.AllFields()})
	if deny.Effect != spi.EffectDeny || len(deny.When) != 0 {
		t.Fatalf("deny: %#v", deny)
	}
}

func TestChangeUsesDiff(t *testing.T) {
	t.Parallel()
	m := &Module{}
	have := []spi.Rule{{Actions: []string{"a"}, Effect: spi.EffectAllow, Fields: schema.AllFields()}}
	want := []spi.Rule{{Actions: []string{"a", "b"}, Effect: spi.EffectAllow, Fields: schema.AllFields()}}
	c := m.Change(have, want, 3)
	if c.Accounts != 3 || len(c.Added) != 1 || len(c.Removed) != 0 {
		t.Fatalf("%+v", c)
	}
}
