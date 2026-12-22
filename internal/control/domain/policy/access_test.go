package policy

import (
	"slices"
	"strings"
	"testing"
)

// classes is the slice of the op table the cases below use.
var classes = map[string]Class{
	"host_user.create": AdminOnly, "identity.whoami": Self, "identity.login": Anonymous,
	"host_user.show": RoleRead, "sshkey.add": OwnerOrAdmin, "sshkey.list": OwnerOrAdmin,
	"service.stop": ServiceOp, "service.start": ServiceOp, "service.delete": ServiceOp,
	"plan.apply": Internal, "access.role.edit": AdminOnly, "identity.passwd": OwnerOrAdmin,
}

func TestCheckRules(t *testing.T) {
	for op, want := range map[string]string{
		"service.stop": "", "service.*": "", "host_user.show": "", "host_user.create": "only public reads and service operations", "user.*": "selects no service operation",
		"plan.apply": "only public reads and service operations", "no.such": "unknown operation", "*": "a wildcard is a prefix", "service.": "unknown operation",
		"identity.whoami": "never part of a role", "identity.login": "only public reads and service operations",
	} {
		err := CheckRules(classes, []Rule{{Effect: EffectAllow, Ops: []string{op}}})
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("CheckRules(%q) = %v, want %q", op, err, want)
		}
	}
	// a selector narrows service operations only
	plain := Selector{Attrs: map[string][]string{"plain": {"true"}}}
	if err := CheckRules(classes, []Rule{{Effect: EffectAllow, Ops: []string{"service.stop", "service.*"}, Selector: plain}}); err != nil {
		t.Errorf("selector on service operations: %v", err)
	}
	if err := CheckRules(classes, []Rule{{Effect: EffectAllow, Ops: []string{"service.stop", "host_user.show"}, Selector: Selector{Attrs: map[string][]string{"name": {"web"}}}}}); err == nil || !strings.Contains(err.Error(), "is a public read") {
		t.Errorf("selector on a public read: %v", err)
	}
	if err := CheckRules(classes, []Rule{{}}); err == nil {
		t.Error("a rule without operations")
	}
}

func TestClassNames(t *testing.T) {
	for c := Anonymous; c <= Internal; c++ {
		if got, ok := ParseClass(c.String()); !ok || got != c {
			t.Errorf("class %d: %q parses as %v", c, c, got)
		}
	}
}

// TestEvaluateMatrix is the decision matrix of the built-in classes and
// the rules of the roles' versions in effect.
func TestEvaluateMatrix(t *testing.T) {
	plain := &Facts{Name: "web", Home: "server", Plain: true}
	priv := &Facts{Name: "db", Home: "server", RunUser: "pg", Origin: "managed", Runtime: "systemd", Hardening: "strict"}
	perms := []Version{
		{Role: "deployer", Version: 7, Rules: []Rule{{Effect: EffectAllow, Ops: []string{"service.start", "service.stop"}, Selector: Selector{Attrs: map[string][]string{"plain": {"true"}}}}}},
		{Role: RoleMember, Version: 2, Rules: MemberTemplate()},
	}
	admin := Subject{User: "admin", Roles: []string{RoleAdmin}, Host: "root"}
	carol := Subject{User: "carol", Roles: []string{"deployer", RoleAdmin}}
	ops := Subject{User: "ops", Roles: []string{"deployer"}}
	bob := Subject{User: "bob", Roles: []string{RoleMember}, Host: "bob-host"}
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
		{admin, "host_user.create", Resource{}, true, "builtin/admin", ScopeFull},
		{carol, "host_user.create", Resource{}, true, "builtin/admin", ScopeFull},
		{bob, "host_user.create", Resource{}, false, "builtin/deny", ""},
		{bob, "identity.whoami", Resource{}, true, "builtin/self", ScopeOwn},
		{admin, "identity.whoami", Resource{}, true, "builtin/self", ScopeOwn},
		{anon, "identity.whoami", Resource{}, false, "builtin/deny", ""},
		{anon, "identity.login", Resource{}, true, "builtin/anonymous", ScopePublic},
		{anon, "host_user.show", Resource{}, false, "builtin/deny", ""},
		{bob, "host_user.show", Resource{Kind: HostUser, HostOwner: "bob-host"}, true, "role/member@2", ScopeOwn},
		{bob, "host_user.show", Resource{Kind: HostUser, HostOwner: "alice"}, true, "role/member@2", ScopePublic},
		{ops, "host_user.show", Resource{Kind: HostUser, HostOwner: "alice"}, false, "builtin/deny", ""},
		{bob, "sshkey.add", Resource{Kind: SSHKey, HostOwner: "bob-host"}, true, "builtin/owner", ScopeOwn},
		{bob, "sshkey.add", Resource{Kind: SSHKey, HostOwner: "bob"}, false, "builtin/deny", ""},
		{carol, "sshkey.add", Resource{Kind: SSHKey, HostOwner: "carol"}, true, "builtin/admin", ScopeFull},
		{ops, "sshkey.add", Resource{Kind: SSHKey}, false, "builtin/deny", ""},
		{bob, "sshkey.list", Resource{Kind: SSHKey, HostOwner: "alice"}, false, "builtin/deny", ""},
		{bob, "identity.passwd", Resource{Kind: Account, Owner: "bob"}, true, "builtin/owner", ScopeOwn},
		{ops, "service.stop", svc(plain), true, "role/deployer@7", ScopeOwn},
		{ops, "service.stop", svc(priv), false, "builtin/deny", ""},
		{ops, "service.delete", svc(plain), false, "builtin/deny", ""},
		{ops, "service.stop", Resource{Kind: Service, Name: "web"}, false, "builtin/deny", ""},
		{ops, "service.stop", Resource{Kind: Service, Services: []Facts{*plain, *priv}}, false, "builtin/deny", ""},
		{bob, "service.stop", svc(plain), false, "builtin/deny", ""},
		{admin, "plan.apply", svc(plain), false, "builtin/deny", ""},
		{admin, "no.such", Resource{}, false, "builtin/deny", ""},
	}
	for _, c := range cases {
		d, _ := Evaluate(Request{Subject: c.s, Op: c.op, Class: classes[c.op], Resource: c.res}, RoleGrants(perms))
		if d.Allow != c.allow || d.Rule != c.rule || (c.allow && d.Scope != c.scope) {
			t.Errorf("%s %s %+v: got %+v", c.s.User, c.op, c.res.Name, d)
		}
	}
	d, trace := Evaluate(Request{Subject: ops, Op: "service.stop", Class: ServiceOp, Resource: svc(priv)}, RoleGrants(perms))
	if len(trace) < 2 {
		t.Errorf("trace %v", trace)
	}
	if d.ReasonCode != ReasonOutOfScope || !slices.ContainsFunc(trace, func(s Step) bool { return s.Key == "trace.attr_not_selected" && s.Args["attr"] == "plain" }) {
		t.Errorf("reason %s, trace %v", d.ReasonCode, trace)
	}
}

// TestEvaluateRoleUnion: the rules of every role an account
// holds apply, and only those.
func TestEvaluateRoleUnion(t *testing.T) {
	web := &Facts{Name: "web", Home: "server", Plain: true}
	perms := []Version{
		{Role: "starter", Version: 1, Rules: []Rule{{Effect: EffectAllow, Ops: []string{"service.start"}}}},
		{Role: "stopper", Version: 4, Rules: []Rule{{Effect: EffectAllow, Ops: []string{"service.stop"}}}},
		{Role: "other", Version: 1, Rules: []Rule{{Effect: EffectAllow, Ops: []string{"service.delete"}}}},
	}
	both := Subject{User: "ops", Roles: []string{"starter", "stopper"}}
	for op, rule := range map[string]string{"service.start": "role/starter@1", "service.stop": "role/stopper@4", "service.delete": ""} {
		d, _ := Evaluate(Request{Subject: both, Op: op, Class: ServiceOp, Resource: Resource{Kind: Service, Name: "web", Service: web}}, RoleGrants(perms))
		if d.Allow != (rule != "") || rule != "" && d.Rule != rule {
			t.Errorf("%s: %+v", op, d)
		}
	}
	one := Subject{User: "ops", Roles: []string{"starter"}}
	if d, _ := Evaluate(Request{Subject: one, Op: "service.stop", Class: ServiceOp, Resource: Resource{Kind: Service, Name: "web", Service: web}}, RoleGrants(perms)); d.Allow {
		t.Errorf("one role holds the other's permission: %+v", d)
	}
}

// TestEvaluateNoRole: an account without a role reaches only what acts
// on itself and its own resources; public reads and service operations
// need a role.
func TestEvaluateNoRole(t *testing.T) {
	none := Subject{User: "nobody", Host: "nobody"}
	perms := []Version{{Role: "starter", Version: 1, Rules: []Rule{{Effect: EffectAllow, Ops: []string{"service.start"}}}}}
	web := &Facts{Name: "web", Home: "server", Plain: true}
	cases := []struct {
		op    string
		res   Resource
		allow bool
		rule  string
	}{
		{"identity.whoami", Resource{}, true, "builtin/self"},
		{"identity.passwd", Resource{Kind: Account, Owner: "nobody"}, true, "builtin/owner"},
		{"sshkey.add", Resource{Kind: SSHKey, HostOwner: "nobody"}, true, "builtin/owner"},
		{"identity.passwd", Resource{Kind: Account, Owner: "bob"}, false, "builtin/deny"},
		{"host_user.show", Resource{Kind: HostUser, HostOwner: "nobody"}, false, "builtin/deny"},
		{"service.start", Resource{Kind: Service, Name: "web", Service: web}, false, "builtin/deny"},
		{"host_user.create", Resource{}, false, "builtin/deny"},
	}
	for _, c := range cases {
		cl := classes[c.op]
		if c.op == "service.start" {
			cl = ServiceOp
		}
		d, _ := Evaluate(Request{Subject: none, Op: c.op, Class: cl, Resource: c.res}, RoleGrants(perms))
		if d.Allow != c.allow || d.Rule != c.rule {
			t.Errorf("%s: %+v", c.op, d)
		}
	}
}

// TestSelectorExactMatch: a selector matches service names and kinds as
// whole strings (no prefix, no case folding, no patterns); a pattern in a
// rule is refused when the rule is written.
func TestSelectorExactMatch(t *testing.T) {
	sel := Selector{Attrs: map[string][]string{"name": {"web"}, "home": {"plain"}}}
	for _, f := range []Facts{{Name: "web2", Home: "plain"}, {Name: "we", Home: "plain"}, {Name: "Web", Home: "plain"}, {Name: "web", Home: "plainer"}, {Name: "web", Home: "Plain"}} {
		if ok, _ := sel.Selects(Service, FactAttrs(f)); ok {
			t.Errorf("selector %+v selected %+v", sel, f)
		}
	}
	if ok, why := sel.Selects(Service, FactAttrs(Facts{Name: "web", Home: "plain"})); !ok {
		t.Errorf("exact facts not selected: %s", why)
	}
	classes := map[string]Class{"service.restart": ServiceOp}
	if err := CheckRules(classes, []Rule{{Effect: EffectAllow, Ops: []string{"service.restart"}, Selector: Selector{Attrs: map[string][]string{"home": {"services"}, "runtime": {"docker"}}}}}); err != nil {
		t.Errorf("home and runtime selector refused: %v", err)
	}
	for _, s := range []Selector{{Attrs: map[string][]string{"name": {"web*"}}}, {Attrs: map[string][]string{"name": {"w?b"}}}, {Attrs: map[string][]string{"name": {"[w]eb"}}}, {Attrs: map[string][]string{"home": {"*"}}}, {Attrs: map[string][]string{"name": {""}}}} {
		if err := CheckRules(classes, []Rule{{Effect: EffectAllow, Ops: []string{"service.restart"}, Selector: s}}); err == nil || !strings.Contains(err.Error(), "exactly") {
			t.Errorf("selector %+v accepted: %v", s, err)
		}
	}
}
