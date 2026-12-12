package policy

import "testing"

// classes is the slice of the op table the cases below use.
var classes = map[string]Class{
	"user.create": AdminOnly, "identity.whoami": PublicRead,
	"user.show": PublicRead, "sshkey.add": SelfOrAdmin, "sshkey.list": SelfOrAdmin,
	"service.stop": ServiceOp, "service.start": ServiceOp, "service.delete": ServiceOp,
	"reconcile.correct": InternalOnly, "policy.grant": AdminOnly, "identity.passwd": SelfOrAdmin,
}

func TestDelegable(t *testing.T) {
	for op, want := range map[string]bool{
		"service.stop": true, "service.*": true, "user.create": false, "user.*": false,
		"reconcile.correct": false, "no.such": false, "*": false, "service.": false,
	} {
		if got := Delegable(classes, op); got != want {
			t.Errorf("Delegable(%q) = %v", op, got)
		}
	}
}

// TestEvaluateMatrix is the daemon's former matrix, minus the internal
// subjects (they stay in the daemon).
func TestEvaluateMatrix(t *testing.T) {
	plain := &Facts{Name: "web", Kind: "server", Plain: true}
	priv := &Facts{Name: "db", Kind: "server", RunUser: "pg", Origin: "managed", Backend: "systemd", Hardening: "strict"}
	perms := []Permission{{ID: 7, Role: "operator", Ops: []string{"service.start", "service.stop"}, Selector: ServiceSelector{PlainOnly: true}}}
	admin := Subject{User: "admin", Role: RoleAdmin, Host: "root"}
	alice := Subject{User: "alice", Role: RoleAdmin, Host: "alice"}
	carol := Subject{User: "carol", Role: RoleAdmin}
	ops := Subject{User: "ops", Role: "operator"}
	bob := Subject{User: "bob", Role: RoleMember, Host: "bob-host"}
	svc := func(f *Facts) Resource { return Resource{Kind: Service, Name: f.Name, Service: f} }
	cases := []struct {
		s     Subject
		op    string
		res   Resource
		allow bool
		rule  string
		scope Scope
	}{
		{admin, "user.create", Resource{}, true, "builtin:admin", ScopeFull},
		{alice, "user.create", Resource{}, true, "builtin:admin", ScopeFull},
		{carol, "user.create", Resource{}, true, "builtin:admin", ScopeFull},
		{bob, "user.create", Resource{}, false, "default-deny", ""},
		{bob, "identity.whoami", Resource{}, true, "builtin:public-read", ScopePublic},
		{bob, "user.show", Resource{Kind: User, HostOwner: "bob-host"}, true, "builtin:public-read", ScopeOwn},
		{bob, "sshkey.add", Resource{Kind: SSHKey, HostOwner: "bob-host"}, true, "builtin:self", ScopeOwn},
		{bob, "sshkey.add", Resource{Kind: SSHKey, HostOwner: "bob"}, false, "default-deny", ""},
		{carol, "sshkey.add", Resource{Kind: SSHKey, HostOwner: "carol"}, true, "builtin:admin", ScopeFull},
		{ops, "sshkey.add", Resource{Kind: SSHKey}, false, "default-deny", ""},
		{bob, "sshkey.list", Resource{Kind: SSHKey, HostOwner: "alice"}, false, "default-deny", ""},
		{bob, "identity.passwd", Resource{Kind: Account, Owner: "bob"}, true, "builtin:self", ScopeOwn},
		{ops, "service.stop", svc(plain), true, "permission:7", ScopeOwn},
		{ops, "service.stop", svc(priv), false, "default-deny", ""},
		{ops, "service.delete", svc(plain), false, "default-deny", ""},
		{ops, "service.stop", Resource{Kind: Service, Name: "web"}, false, "default-deny", ""},
		{ops, "service.stop", Resource{Kind: Service, Services: []Facts{*plain, *priv}}, false, "default-deny", ""},
		{bob, "service.stop", svc(plain), false, "default-deny", ""},
		{admin, "reconcile.correct", svc(plain), false, "default-deny", ""},
		{alice, "no.such", Resource{}, false, "default-deny", ""},
	}
	for _, c := range cases {
		d := Evaluate(Request{Subject: c.s, Op: c.op, Class: classes[c.op], Resource: c.res}, perms)
		if d.Allow != c.allow || d.Rule != c.rule || (c.allow && d.Scope != c.scope) {
			t.Errorf("%s %s %+v: got %+v", c.s.User, c.op, c.res.Name, d)
		}
	}
	if _, trace := Explain(Request{Subject: ops, Op: "service.stop", Class: ServiceOp, Resource: svc(priv)}, perms); len(trace) < 2 {
		t.Errorf("trace %v", trace)
	}
	if d := Evaluate(Request{Subject: ops, Op: "service.stop", Class: ServiceOp, Resource: svc(priv)}, perms); d.Reason != "service db is not plain: hardening strict" && d.Reason != "service db is not plain: runs as pg:" {
		t.Errorf("reason %q", d.Reason)
	}
}
