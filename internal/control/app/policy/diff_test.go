package policy

import (
	"reflect"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

func TestDiffOps(t *testing.T) {
	t.Parallel()
	have := []dpol.Rule{{Actions: []string{"a.list", "a.show"}, Fields: dpol.AllFields()}}
	want := []dpol.Rule{{Actions: []string{"a.show", "a.edit"}, Fields: dpol.AllFields()}}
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
		Effect: string(dpol.EffectAllow),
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
	if rule.Effect != dpol.EffectAllow {
		t.Fatalf("effect %v", rule.Effect)
	}
	if len(rule.When) != 1 || rule.When[0].All[0].Eq == nil || rule.When[0].All[0].Eq.Left.Ref != "resource.name" {
		t.Fatalf("when: %#v", rule.When)
	}
	back := rulesAPI([]dpol.Rule{rule})
	if len(back) != 1 || back[0].Ops[0] != "service.show" || !back[0].Fields.Equal(api.SomeFields("name", "ports")) {
		t.Fatalf("back: %#v", back)
	}
	deny := ruleFromAPI(api.RoleRule{Ops: []string{"x"}, Effect: string(dpol.EffectDeny), Fields: api.AllFields()})
	if deny.Effect != dpol.EffectDeny || len(deny.When) != 0 {
		t.Fatalf("deny: %#v", deny)
	}
}

type stubRuleEngine struct{}

func (stubRuleEngine) CheckRules(map[string]api.OpMeta, []dpol.Rule, map[string][]string) error {
	return nil
}
func (stubRuleEngine) CanonicalRules(rs []dpol.Rule) []dpol.Rule { return rs }
func (stubRuleEngine) RuleDigest([]dpol.Rule) string             { return "" }
func (stubRuleEngine) MemberTemplate() []dpol.Rule               { return nil }
func (stubRuleEngine) AdminTemplate(map[string]api.OpMeta) []dpol.Rule {
	return nil
}
func (stubRuleEngine) DiffRules(have, want []dpol.Rule) (added, removed []dpol.Rule) {
	a, d := diffOps(have, want)
	if len(a) > 0 {
		added = []dpol.Rule{{Effect: dpol.EffectAllow, Actions: a, Fields: dpol.AllFields()}}
	}
	if len(d) > 0 {
		removed = []dpol.Rule{{Effect: dpol.EffectAllow, Actions: d, Fields: dpol.AllFields()}}
	}
	return added, removed
}

func TestChangeUsesDiff(t *testing.T) {
	t.Parallel()
	m := &Module{Engine: stubRuleEngine{}}
	have := []dpol.Rule{{Actions: []string{"a"}, Effect: dpol.EffectAllow, Fields: dpol.AllFields()}}
	want := []dpol.Rule{{Actions: []string{"a", "b"}, Effect: dpol.EffectAllow, Fields: dpol.AllFields()}}
	c := m.Change(have, want, 3)
	if c.Accounts != 3 || len(c.Added) != 1 || len(c.Removed) != 0 {
		t.Fatalf("%+v", c)
	}
}
