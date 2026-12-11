package authz

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func TestEveryOpHasExactlyOneRule(t *testing.T) {
	h := map[api.Op]bool{}
	for op := range api.Ops {
		h[op] = true
	}
	if err := SelfCheck(h); err != nil {
		t.Fatal(err)
	}
	delete(h, api.OpWhoami)
	if err := SelfCheck(h); err == nil {
		t.Fatal("missing handler not detected")
	}
}

func TestRules(t *testing.T) {
	alice := Principal{UID: 1001, User: "alice"}
	ops := Principal{UID: 61000, User: "ops"}
	adm := Principal{UID: 1003, User: "adm1", Admin: true}
	if Check(api.OpUserGrantSudo, alice, &api.NameParams{Name: "alice"}).Allow {
		t.Error("alice may grant sudo (C1)")
	}
	if Check(api.OpUserGrantSudo, ops, &api.NameParams{Name: "ops"}).Allow {
		t.Error("ops has privileges")
	}
	if !Check(api.OpUserGrantSudo, adm, &api.NameParams{Name: "alice"}).Allow {
		t.Error("admin denied")
	}
	if !Check(api.OpKeyAdd, alice, &api.KeyAddParams{User: "alice"}).Allow {
		t.Error("self denied")
	}
	if Check(api.OpKeyAdd, alice, &api.KeyAddParams{User: "bob"}).Allow {
		t.Error("alice may add bob's key")
	}
	if Check("system.rootshell", adm, nil).Allow {
		t.Error("unknown op allowed")
	}
	if !IsAdmin(0, "root", nil, nil, nil) || !IsAdmin(5, "x", []string{"sudo"}, nil, []string{"sudo"}) || IsAdmin(5, "x", []string{"ops"}, nil, []string{"sudo"}) {
		t.Error("IsAdmin")
	}
}
