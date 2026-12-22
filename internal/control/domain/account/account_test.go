package account

import "testing"

var lay = Layout{OpsUser: "ops", OpsGroup: "ops"}

func TestUnmanagedLoginUserIsManageable(t *testing.T) {
	u := UserFact{Name: "bob", UID: 1001, Home: "/home/bob", Shell: "/bin/bash"}
	v := ViewUser(u, Origin{}, lay)
	if !v.Manageable || !v.CanSudo || v.Kind != "human" {
		t.Fatalf("%+v", v)
	}
}

func TestDisabledUserCannotSudo(t *testing.T) {
	u := UserFact{Name: "carol", UID: 1002, Home: "/home/carol", Shell: "/usr/sbin/nologin"}
	v := ViewUser(u, Origin{Kind: "human"}, lay)
	if !v.Manageable || !v.Disabled || v.CanSudo {
		t.Fatalf("%+v", v)
	}
}

func TestReservedUserIsNotManageable(t *testing.T) {
	v := ViewUser(UserFact{Name: "root", UID: 0, Home: "/root", Shell: "/bin/bash"}, Origin{}, lay)
	if v.Manageable || v.Deny != DenyReserved {
		t.Fatalf("%+v", v)
	}
}

func TestSudoGroupIsReadOnly(t *testing.T) {
	g := ViewGroup(GroupFact{Name: "sudo", GID: 27, Members: []string{"alice"}}, lay)
	if g.Manageable {
		t.Fatalf("%+v", g)
	}
}
