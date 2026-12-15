package sqlwhere

import (
	"reflect"
	"testing"
)

func TestWhere(t *testing.T) {
	q, args := (&Where{}).Eq("a", "").Cmp("ts", ">=", 0).SQL()
	if q != "" || args != nil {
		t.Fatalf("empty: %q %v", q, args)
	}
	q, args = (&Where{}).Eq("user", "bob").Prefix("op", "service.").AnyEq("ok", "decision", "outcome").Cmp("seq", "<", 9).SQL()
	if q != " WHERE user=? AND substr(op,1,?)=? AND (decision=? OR outcome=?) AND seq<?" ||
		!reflect.DeepEqual(args, []any{"bob", 8, "service.", "ok", "ok", int64(9)}) {
		t.Fatalf("got %q %v", q, args)
	}
}

// Scoped matches a channel and its named channels, never a bare prefix.
func TestScoped(t *testing.T) {
	q, args := (&Where{}).Scoped("via", "").SQL()
	if q != "" || args != nil {
		t.Fatalf("empty: %q %v", q, args)
	}
	q, args = (&Where{}).Scoped("via", "web").SQL()
	if q != " WHERE (via=? OR substr(via,1,?)=?)" || !reflect.DeepEqual(args, []any{"web", 4, "web:"}) {
		t.Fatalf("got %q %v", q, args)
	}
}
