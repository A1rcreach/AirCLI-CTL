package policy

import (
	"strings"
	"testing"
)

// classes is the slice of the op table the cases below use.
var classes = map[string]Class{
	"user.create": AdminOnly, "identity.whoami": Self, "identity.login": Entry,
	"user.show": PublicRead, "sshkey.add": SelfOrAdmin, "sshkey.list": SelfOrAdmin,
	"service.stop": ServiceOp, "service.start": ServiceOp, "service.delete": ServiceOp,
	"plan.apply": LinkOnly, "policy.role.edit": AdminOnly, "identity.passwd": SelfOrAdmin,
}

func TestCheckRules(t *testing.T) {
	for op, want := range map[string]string{
		"service.stop": "", "service.*": "", "user.show": "", "user.create": "only public reads and service operations", "user.*": "selects no service operation",
		"plan.apply": "only public reads and service operations", "no.such": "unknown operation", "*": "a wildcard is a prefix", "service.": "unknown operation",
		"identity.whoami": "never part of a role", "identity.login": "only public reads and service operations",
	} {
		err := CheckRules(classes, []Rule{{Ops: []string{op}}})
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("CheckRules(%q) = %v, want %q", op, err, want)
		}
	}
	// a selector narrows service operations only
	plain := ServiceSelector{PlainOnly: true}
	if err := CheckRules(classes, []Rule{{Ops: []string{"service.stop", "service.*"}, Selector: plain}}); err != nil {
		t.Errorf("selector on service operations: %v", err)
	}
	if err := CheckRules(classes, []Rule{{Ops: []string{"service.stop", "user.show"}, Selector: ServiceSelector{Names: []string{"web"}}}}); err == nil || !strings.Contains(err.Error(), "is a public read") {
		t.Errorf("selector on a public read: %v", err)
	}
	if err := CheckRules(classes, []Rule{{}}); err == nil {
		t.Error("a rule without operations")
	}
}

func TestClassNames(t *testing.T) {
	for c := Entry; c <= LinkOnly; c++ {
		if got, ok := ParseClass(c.String()); !ok || got != c {
			t.Errorf("class %d: %q parses as %v", c, c, got)
		}
	}
}

// TestEvaluateMatrix is the decision matrix of the built-in classes and
// the rules of the roles' versions in effect.
func TestEvaluateMatrix(t *testing.T) {
	plain := &Facts{Name: "web", Kind: "server", Plain: true}
	priv := &Facts{Name: "db", Kind: "server", RunUser: "pg", Origin: "managed", Runtime: "systemd", Hardening: "strict"}
	perms := []Version{
		{Role: "deployer", Version: 7, Rules: []Rule{{Ops: []string{"service.start", "service.stop"}, Selector: ServiceSelector{PlainOnly: true}}}},
		{Role: RoleUser, Version: 2, Rules: UserFactory()},
	}
	admin := Subject{User: "admin", Roles: []string{RoleAdmin}, Host: "root"}
	carol := Subject{User: "carol", Roles: []string{"deployer", RoleAdmin}}
	ops := Subject{User: "ops", Roles: []string{"deployer"}}
	bob := Subject{User: "bob", Roles: []string{RoleUser}, Host: "bob-host"}
	anon := Subject{}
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
		{carol, "user.create", Resource{}, true, "builtin:admin", ScopeFull},
		{bob, "user.create", Resource{}, false, "default-deny", ""},
		{bob, "identity.whoami", Resource{}, true, "builtin:self", ScopeOwn},
		{admin, "identity.whoami", Resource{}, true, "builtin:self", ScopeOwn},
		{anon, "identity.whoami", Resource{}, false, "default-deny", ""},
		{anon, "identity.login", Resource{}, true, "builtin:entry", ScopePublic},
		{anon, "user.show", Resource{}, false, "default-deny", ""},
		{bob, "user.show", Resource{Kind: User, HostOwner: "bob-host"}, true, "role:user@2", ScopeOwn},
		{bob, "user.show", Resource{Kind: User, HostOwner: "alice"}, true, "role:user@2", ScopePublic},
		{ops, "user.show", Resource{Kind: User, HostOwner: "alice"}, false, "default-deny", ""},
		{bob, "sshkey.add", Resource{Kind: SSHKey, HostOwner: "bob-host"}, true, "builtin:self", ScopeOwn},
		{bob, "sshkey.add", Resource{Kind: SSHKey, HostOwner: "bob"}, false, "default-deny", ""},
		{carol, "sshkey.add", Resource{Kind: SSHKey, HostOwner: "carol"}, true, "builtin:admin", ScopeFull},
		{ops, "sshkey.add", Resource{Kind: SSHKey}, false, "default-deny", ""},
		{bob, "sshkey.list", Resource{Kind: SSHKey, HostOwner: "alice"}, false, "default-deny", ""},
		{bob, "identity.passwd", Resource{Kind: Account, Owner: "bob"}, true, "builtin:self", ScopeOwn},
		{ops, "service.stop", svc(plain), true, "role:deployer@7", ScopeOwn},
		{ops, "service.stop", svc(priv), false, "default-deny", ""},
		{ops, "service.delete", svc(plain), false, "default-deny", ""},
		{ops, "service.stop", Resource{Kind: Service, Name: "web"}, false, "default-deny", ""},
		{ops, "service.stop", Resource{Kind: Service, Services: []Facts{*plain, *priv}}, false, "default-deny", ""},
		{bob, "service.stop", svc(plain), false, "default-deny", ""},
		{admin, "plan.apply", svc(plain), false, "default-deny", ""},
		{admin, "no.such", Resource{}, false, "default-deny", ""},
	}
	for _, c := range cases {
		d, _ := Evaluate(Request{Subject: c.s, Op: c.op, Class: classes[c.op], Resource: c.res}, perms)
		if d.Allow != c.allow || d.Rule != c.rule || (c.allow && d.Scope != c.scope) {
			t.Errorf("%s %s %+v: got %+v", c.s.User, c.op, c.res.Name, d)
		}
	}
	d, trace := Evaluate(Request{Subject: ops, Op: "service.stop", Class: ServiceOp, Resource: svc(priv)}, perms)
	if len(trace) < 2 {
		t.Errorf("trace %v", trace)
	}
	if d.Reason != "service db is not plain: hardening strict" && d.Reason != "service db is not plain: runs as pg:" {
		t.Errorf("reason %q", d.Reason)
	}
}

// TestEvaluateRoleUnion: the rules of every role an account
// holds apply, and only those.
func TestEvaluateRoleUnion(t *testing.T) {
	web := &Facts{Name: "web", Kind: "server", Plain: true}
	perms := []Version{
		{Role: "starter", Version: 1, Rules: []Rule{{Ops: []string{"service.start"}}}},
		{Role: "stopper", Version: 4, Rules: []Rule{{Ops: []string{"service.stop"}}}},
		{Role: "other", Version: 1, Rules: []Rule{{Ops: []string{"service.delete"}}}},
	}
	both := Subject{User: "ops", Roles: []string{"starter", "stopper"}}
	for op, rule := range map[string]string{"service.start": "role:starter@1", "service.stop": "role:stopper@4", "service.delete": ""} {
		d, _ := Evaluate(Request{Subject: both, Op: op, Class: ServiceOp, Resource: Resource{Kind: Service, Name: "web", Service: web}}, perms)
		if d.Allow != (rule != "") || rule != "" && d.Rule != rule {
			t.Errorf("%s: %+v", op, d)
		}
	}
	one := Subject{User: "ops", Roles: []string{"starter"}}
	if d, _ := Evaluate(Request{Subject: one, Op: "service.stop", Class: ServiceOp, Resource: Resource{Kind: Service, Name: "web", Service: web}}, perms); d.Allow {
		t.Errorf("one role holds the other's permission: %+v", d)
	}
}

// TestEvaluateNoRole: an account without a role reaches only what acts
// on itself and its own resources; public reads and service operations
// need a role.
func TestEvaluateNoRole(t *testing.T) {
	none := Subject{User: "nobody", Host: "nobody"}
	perms := []Version{{Role: "starter", Version: 1, Rules: []Rule{{Ops: []string{"service.start"}}}}}
	web := &Facts{Name: "web", Kind: "server", Plain: true}
	cases := []struct {
		op    string
		res   Resource
		allow bool
		rule  string
	}{
		{"identity.whoami", Resource{}, true, "builtin:self"},
		{"identity.passwd", Resource{Kind: Account, Owner: "nobody"}, true, "builtin:self"},
		{"sshkey.add", Resource{Kind: SSHKey, HostOwner: "nobody"}, true, "builtin:self"},
		{"identity.passwd", Resource{Kind: Account, Owner: "bob"}, false, "default-deny"},
		{"user.show", Resource{Kind: User, HostOwner: "nobody"}, false, "no-role"},
		{"service.start", Resource{Kind: Service, Name: "web", Service: web}, false, "no-role"},
		{"user.create", Resource{}, false, "no-role"},
	}
	for _, c := range cases {
		cl := classes[c.op]
		if c.op == "service.start" {
			cl = ServiceOp
		}
		d, _ := Evaluate(Request{Subject: none, Op: c.op, Class: cl, Resource: c.res}, perms)
		if d.Allow != c.allow || d.Rule != c.rule {
			t.Errorf("%s: %+v", c.op, d)
		}
	}
}

// TestSelectorExactMatch: a selector matches service names and kinds as
// whole strings (no prefix, no case folding, no patterns); a pattern in a
// rule is refused when the rule is written.
func TestSelectorExactMatch(t *testing.T) {
	sel := ServiceSelector{Names: []string{"web"}, Kinds: []string{"plain"}}
	for _, f := range []Facts{{Name: "web2", Kind: "plain"}, {Name: "we", Kind: "plain"}, {Name: "Web", Kind: "plain"}, {Name: "web", Kind: "plainer"}, {Name: "web", Kind: "Plain"}} {
		if ok, _ := sel.Selects(f); ok {
			t.Errorf("selector %+v selected %+v", sel, f)
		}
	}
	if ok, why := sel.Selects(Facts{Name: "web", Kind: "plain"}); !ok {
		t.Errorf("exact facts not selected: %s", why)
	}
	classes := map[string]Class{"service.restart": ServiceOp}
	for _, s := range []ServiceSelector{{Names: []string{"web*"}}, {Names: []string{"w?b"}}, {Names: []string{"[w]eb"}}, {Kinds: []string{"*"}}, {Names: []string{""}}} {
		if err := CheckRules(classes, []Rule{{Ops: []string{"service.restart"}, Selector: s}}); err == nil || !strings.Contains(err.Error(), "exactly") {
			t.Errorf("selector %+v accepted: %v", s, err)
		}
	}
}
