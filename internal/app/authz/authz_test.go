package authz

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

type repo struct {
	port.PolicyRepo
	perms []access.Permission
}

func (r *repo) ListPermissions() ([]access.Permission, error) { return r.perms, nil }

// classes is the slice of the op table the cases below use.
var classes = map[string]access.Class{
	"user.create": access.AdminOnly, "identity.whoami": access.PublicRead,
	"user.show": access.PublicRead, "sshkey.add": access.SelfOrAdmin, "sshkey.list": access.SelfOrAdmin,
	"service.stop": access.ServiceOp, "service.start": access.ServiceOp, "service.delete": access.ServiceOp,
	"reconcile.correct": access.InternalOnly, "policy.grant": access.AdminOnly, "identity.passwd": access.SelfOrAdmin,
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

func TestEvaluateMatrix(t *testing.T) {
	plain := &service.Facts{Name: "web", Kind: "server", Plain: true}
	priv := &service.Facts{Name: "db", Kind: "server", RunUser: "pg", Plain: false}
	r := &repo{perms: []access.Permission{{ID: 7, Role: "operator", Ops: []string{"service.start", "service.stop"},
		Selector: access.ServiceSelector{PlainOnly: true}}}}
	root := access.Subject{UID: 0, User: "root", Role: access.RoleAdmin, Host: "root"}
	alice := access.Subject{UID: 1001, User: "alice", Role: access.RoleAdmin, Host: "alice"}
	carol := access.Subject{UID: 1003, User: "carol", Role: access.RoleAdmin}
	ops := access.Subject{UID: 1000, User: "ops", Role: "operator"}
	bob := access.Subject{UID: 1002, User: "bob", Role: access.RoleMember, Host: "bob-host"}
	web := access.Subject{UID: 900, User: access.CTLService}
	rec := access.Internal("reconciler")
	svc := func(f *service.Facts) access.Resource {
		return access.Resource{Kind: access.Service, Name: f.Name, Service: f}
	}
	cases := []struct {
		s     access.Subject
		op    string
		res   access.Resource
		allow bool
		rule  string
		scope access.Scope
	}{
		{root, "user.create", access.Resource{}, true, "builtin:admin", access.ScopeFull},
		{alice, "user.create", access.Resource{}, true, "builtin:admin", access.ScopeFull},
		{carol, "user.create", access.Resource{}, true, "builtin:admin", access.ScopeFull},
		{bob, "user.create", access.Resource{}, false, "default-deny", ""},
		{bob, "identity.whoami", access.Resource{}, true, "builtin:public-read", access.ScopePublic},
		{bob, "user.show", access.Resource{Kind: access.User, HostOwner: "bob-host"}, true, "builtin:public-read", access.ScopeOwn},
		{bob, "sshkey.add", access.Resource{Kind: access.SSHKey, HostOwner: "bob-host"}, true, "builtin:self", access.ScopeOwn},
		{bob, "sshkey.add", access.Resource{Kind: access.SSHKey, HostOwner: "bob"}, false, "default-deny", ""},
		{carol, "sshkey.add", access.Resource{Kind: access.SSHKey, HostOwner: "carol"}, true, "builtin:admin", access.ScopeFull},
		{ops, "sshkey.add", access.Resource{Kind: access.SSHKey, HostOwner: ""}, false, "default-deny", ""},
		{bob, "sshkey.list", access.Resource{Kind: access.SSHKey, HostOwner: "alice"}, false, "default-deny", ""},
		{bob, "identity.passwd", access.Resource{Kind: access.Account, Owner: "bob"}, true, "builtin:self", access.ScopeOwn},
		{web, "service.stop", svc(plain), false, "default-deny", ""},
		{web, "identity.whoami", access.Resource{}, true, "builtin:public-read", access.ScopePublic},
		{ops, "service.stop", svc(plain), true, "permission:7", access.ScopeOwn},
		{ops, "service.stop", svc(priv), false, "default-deny", ""},
		{ops, "service.delete", svc(plain), false, "default-deny", ""},
		{ops, "service.stop", access.Resource{Kind: access.Service, Name: "web"}, false, "default-deny", ""},
		{ops, "service.stop", access.Resource{Kind: access.Service, Services: []service.Facts{*plain, *priv}}, false, "default-deny", ""},
		{bob, "service.stop", svc(plain), false, "default-deny", ""},
		{rec, "reconcile.correct", svc(plain), true, "builtin:internal-auto", access.ScopeFull},
		{rec, "reconcile.correct", svc(priv), false, "default-deny", ""},
		{rec, "service.stop", svc(plain), false, "default-deny", ""},
		{root, "reconcile.correct", svc(plain), false, "default-deny", ""},
		{alice, "no.such", access.Resource{}, false, "default-deny", ""},
	}
	p := New(r)
	for _, c := range cases {
		d := p.Evaluate(context.Background(), access.Request{Subject: c.s, Op: c.op, Class: classes[c.op], Resource: c.res})
		if d.Allow != c.allow || d.Rule != c.rule || (c.allow && d.Scope != c.scope) {
			t.Errorf("%s %s %+v: got %+v", c.s.User, c.op, c.res.Name, d)
		}
	}
}
