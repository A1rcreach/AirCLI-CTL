package policy

import (
	"reflect"
	"testing"
)

// TestChangeOpsBySelector: a change lists the operations, each under its
// selector, that appear and disappear; a selector change is a removal and
// an addition.
func TestChangeOpsBySelector(t *testing.T) {
	web := ServiceSelector{Names: []string{"web"}}
	have := []Rule{{Ops: []string{"host_user.list", "group.list"}}, {Ops: []string{"service.restart", "service.stop"}, Selector: web}}
	want := []Rule{{Ops: []string{"host_user.list"}}, {Ops: []string{"service.restart"}, Selector: web}, {Ops: []string{"service.stop"}}}
	added, removed := Change(have, want)
	if !reflect.DeepEqual(added, []Rule{{Ops: []string{"service.stop"}, Selector: ServiceSelector{Names: []string{}, Homes: []string{}, Runtimes: []string{}}}}) {
		t.Errorf("added %+v", added)
	}
	if !reflect.DeepEqual(removed, Canonical([]Rule{{Ops: []string{"group.list"}}, {Ops: []string{"service.stop"}, Selector: web}})) {
		t.Errorf("removed %+v", removed)
	}
	if a, r := Change(have, have); len(a) != 0 || len(r) != 0 {
		t.Errorf("no change: %+v %+v", a, r)
	}
}
