package policy

import (
	"reflect"
	"testing"
)

func TestChangeOpsByCondition(t *testing.T) {
	web := []Cond{EqStr("resource.name", "web")}
	have := []Rule{
		{Effect: EffectAllow, Ops: []string{"host_user.list", "group.list"}},
		{Effect: EffectAllow, Ops: []string{"service.restart", "service.stop"}, When: web},
	}
	want := []Rule{
		{Effect: EffectAllow, Ops: []string{"host_user.list"}},
		{Effect: EffectAllow, Ops: []string{"service.restart"}, When: web},
		{Effect: EffectAllow, Ops: []string{"service.stop"}},
	}
	added, removed := Change(have, want)
	if !reflect.DeepEqual(added, []Rule{{Effect: EffectAllow, Ops: []string{"service.stop"}}}) {
		t.Errorf("added %+v", added)
	}
	if !reflect.DeepEqual(removed, Canonical([]Rule{
		{Effect: EffectAllow, Ops: []string{"group.list"}},
		{Effect: EffectAllow, Ops: []string{"service.stop"}, When: web},
	})) {
		t.Errorf("removed %+v", removed)
	}
	if a, r := Change(have, have); len(a) != 0 || len(r) != 0 {
		t.Errorf("no change: %+v %+v", a, r)
	}
}
