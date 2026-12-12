package authz

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

type repo struct {
	pol    port.Policy
	grants []access.GroupGrant
}

func (r *repo) GetPolicy() (port.Policy, error)             { return r.pol, nil }
func (r *repo) SetPolicy(p port.Policy) error               { r.pol = p; return nil }
func (r *repo) ListGrants() ([]access.GroupGrant, error)    { return r.grants, nil }
func (r *repo) AddGrant(g access.GroupGrant) (int64, error) { return 0, nil }
func (r *repo) DeleteGrant(int64) error                     { return nil }

// classes is the slice of the op table the cases below use.
var classes = map[string]access.Class{
	"user.create": access.AdminOnly, "identity.whoami": access.PublicRead,
	"user.show": access.PublicRead, "sshkey.add": access.SelfOrAdmin, "sshkey.list": access.SelfOrAdmin,
	"service.stop": access.ServiceOp, "service.start": access.ServiceOp, "service.delete": access.ServiceOp,
	"reconcile.correct": access.InternalOnly, "policy.grant": access.AdminOnly,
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
	r := &repo{pol: port.Policy{AdminGroups: []string{"sudo"}, AdminUsers: []string{"carol"}},
		grants: []access.GroupGrant{{ID: 7, Group: "ops", Ops: []string{"service.start", "service.stop"},
			Selector: access.ServiceSelector{PlainOnly: true}}}}
	root := access.Subject{UID: 0, User: "root"}
	alice := access.Subject{UID: 1001, User: "alice", Groups: []string{"alice", "sudo"}}
	carol := access.Subject{UID: 1003, User: "carol", Groups: []string{"carol"}}
	ops := access.Subject{UID: 1000, User: "ops", Groups: []string{"ops"}}
	bob := access.Subject{UID: 1002, User: "bob", Groups: []string{"bob"}}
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
		{bob, "user.show", access.Resource{Kind: access.User, Owner: "bob"}, true, "builtin:public-read", access.ScopeOwn},
		{bob, "sshkey.add", access.Resource{Kind: access.SSHKey, Owner: "bob"}, true, "builtin:self", access.ScopeOwn},
		{bob, "sshkey.add", access.Resource{Kind: access.SSHKey, Owner: "alice"}, false, "default-deny", ""},
		{bob, "sshkey.list", access.Resource{Kind: access.SSHKey, Owner: "alice"}, false, "default-deny", ""},
		{ops, "service.stop", svc(plain), true, "grant:7", access.ScopeOwn},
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
