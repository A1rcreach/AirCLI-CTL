package policy

import (
	"reflect"
	"testing"
)

// TestChangeOpsBySelector: a change lists the operations, each under its
// selector, that appear and disappear; a selector change is a removal and
// an addition.
func TestChangeOpsBySelector(t *testing.T) {
	web := Selector{Attrs: map[string][]string{"name": {"web"}}}
	have := []Rule{{Effect: EffectAllow, Ops: []string{"host_user.list", "group.list"}}, {Effect: EffectAllow, Ops: []string{"service.restart", "service.stop"}, Selector: web}}
	want := []Rule{{Effect: EffectAllow, Ops: []string{"host_user.list"}}, {Effect: EffectAllow, Ops: []string{"service.restart"}, Selector: web}, {Effect: EffectAllow, Ops: []string{"service.stop"}}}
	added, removed := Change(have, want)
	if !reflect.DeepEqual(added, []Rule{{Effect: EffectAllow, Ops: []string{"service.stop"}}}) {
		t.Errorf("added %+v", added)
	}
	if !reflect.DeepEqual(removed, Canonical([]Rule{{Effect: EffectAllow, Ops: []string{"group.list"}}, {Effect: EffectAllow, Ops: []string{"service.stop"}, Selector: web}})) {
		t.Errorf("removed %+v", removed)
	}
	if a, r := Change(have, have); len(a) != 0 || len(r) != 0 {
		t.Errorf("no change: %+v %+v", a, r)
	}
}
