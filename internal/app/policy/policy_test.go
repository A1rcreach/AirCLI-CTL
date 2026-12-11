package policy

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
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

func TestClassesCoverAPI(t *testing.T) {
	if err := SelfCheck(); err != nil {
		t.Fatal(err)
	}
	for op, c := range Classes {
		if Delegable(string(op)) != (c == ServiceOp) {
			t.Errorf("%s: delegable=%v class=%s", op, Delegable(string(op)), c)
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
		op    api.Op
		res   access.Resource
		allow bool
		rule  string
		scope access.Scope
	}{
		{root, api.OpUserCreate, access.Resource{}, true, "builtin:admin", access.ScopeFull},
		{alice, api.OpUserCreate, access.Resource{}, true, "builtin:admin", access.ScopeFull},
		{carol, api.OpUserCreate, access.Resource{}, true, "builtin:admin", access.ScopeFull},
		{bob, api.OpUserCreate, access.Resource{}, false, "default-deny", ""},
		{bob, api.OpWhoami, access.Resource{}, true, "builtin:public-read", access.ScopePublic},
		{bob, api.OpUserShow, access.Resource{Kind: access.User, Owner: "bob"}, true, "builtin:public-read", access.ScopeOwn},
		{bob, api.OpKeyAdd, access.Resource{Kind: access.Key, Owner: "bob"}, true, "builtin:self", access.ScopeOwn},
		{bob, api.OpKeyAdd, access.Resource{Kind: access.Key, Owner: "alice"}, false, "default-deny", ""},
		{bob, api.OpKeyList, access.Resource{Kind: access.Key, Owner: "alice"}, false, "default-deny", ""},
		{ops, api.OpServiceStop, svc(plain), true, "grant:7", access.ScopeOwn},
		{ops, api.OpServiceStop, svc(priv), false, "default-deny", ""},
		{ops, api.OpServiceDelete, svc(plain), false, "default-deny", ""},
		{ops, api.OpServiceStop, access.Resource{Kind: access.Service, Name: "web"}, false, "default-deny", ""},
		{ops, api.OpServiceStop, access.Resource{Kind: access.Service, Services: []service.Facts{*plain, *priv}}, false, "default-deny", ""},
		{bob, api.OpServiceStop, svc(plain), false, "default-deny", ""},
		{rec, api.OpReconcileCorrect, svc(plain), true, "builtin:internal-auto", access.ScopeFull},
		{rec, api.OpReconcileCorrect, svc(priv), false, "default-deny", ""},
		{rec, api.OpServiceStop, svc(plain), false, "default-deny", ""},
		{root, api.OpReconcileCorrect, svc(plain), false, "default-deny", ""},
		{alice, api.Op("no.such"), access.Resource{}, false, "default-deny", ""},
	}
	p := New(r)
	for _, c := range cases {
		d := p.Evaluate(context.Background(), access.Request{Subject: c.s, Op: string(c.op), Resource: c.res})
		if d.Allow != c.allow || d.Rule != c.rule || (c.allow && d.Scope != c.scope) {
			t.Errorf("%s %s %+v: got %+v", c.s.User, c.op, c.res.Name, d)
		}
	}
}
