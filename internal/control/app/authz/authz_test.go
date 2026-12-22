package authz

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// snapshot is a ctl.db stand-in that counts its read transactions and
// fails any read made outside one.
type snapshot struct {
	reads          int
	open           bool
	disabled, gone bool
	t              *testing.T
}

func (s *snapshot) Read(_ context.Context, fn func(Repo) error) error {
	s.reads++
	s.open = true
	defer func() { s.open = false }()
	return fn(s)
}

func (s *snapshot) Write(context.Context, func(Repo) error) error { panic("a decision never writes") }

func (s *snapshot) in() {
	if !s.open {
		s.t.Fatal("read outside the snapshot")
	}
}

func (s *snapshot) AuthzRevision() (int64, error) { s.in(); return 7, nil }
func (s *snapshot) Account(user string) (port.Account, error) {
	s.in()
	if s.gone {
		return port.Account{}, fault.User(fault.NotFound, "err.detail.access.no_account", map[string]string{"account": fmt.Sprint(user)}, "no account %s", user)
	}
	return port.Account{User: user, Disabled: s.disabled}, nil
}
func (s *snapshot) RolesOf(string) ([]string, error) { s.in(); return []string{"ops"}, nil }
func (s *snapshot) GrantsOf(string) ([]policy.Grant, error) {
	s.in()
	return []policy.Grant{{ID: "role:bob:ops", Account: "bob", Source: policy.GrantRole, Role: "ops"}}, nil
}
func (s *snapshot) Current([]string) ([]policy.Version, error) {
	s.in()
	return []policy.Version{{Role: "ops", Version: 3, Rules: []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{"host_user.list"}}}}}, nil
}

// TestEvaluateSingleSnapshot: the revision, the account, its roles and
// their versions come from one read transaction, and the decision carries
// that revision; the caller's resolved roles do not count.
func TestEvaluateSingleSnapshot(t *testing.T) {
	s := &snapshot{t: t}
	p := &Policy{Store: s}
	c := module.Caller{User: "bob", Roles: []string{"admin"}}
	d, err := p.Authorize(context.Background(), c, api.OpHostUserList, policy.RoleRead, policy.Resource{})
	if err != nil || !d.Allow || d.Rule != "role/ops@3" || d.Revision != 7 {
		t.Fatalf("decision %+v %v", d, err)
	}
	if s.reads != 1 {
		t.Fatalf("%d read transactions", s.reads)
	}
	if !slices.Equal(d.Roles, []string{"role/ops@3"}) || d.ReasonCode != policy.ReasonRole {
		t.Fatalf("roles %v reason %s", d.Roles, d.ReasonCode)
	}
}

// TestExplainAccountReasons: an account the snapshot shows disabled or
// gone is denied with its fixed word, whatever the caller was resolved as.
func TestExplainAccountReasons(t *testing.T) {
	for _, c := range []struct {
		s    *snapshot
		want string
	}{{&snapshot{t: t, disabled: true}, policy.ReasonAccountDisabled}, {&snapshot{t: t, gone: true}, policy.ReasonAccountDeleted}} {
		d, trace, err := explain(&Policy{Store: c.s}, module.Caller{User: "bob", Roles: []string{"admin"}}, api.OpHostUserList, policy.RoleRead, policy.Resource{})
		if err != nil || d.Allow || d.ReasonCode != c.want || d.Revision != 7 || len(trace) != 1 {
			t.Errorf("want %s: %+v %v %v", c.want, d, trace, err)
		}
	}
}

var _ port.UnitOfWork[Repo] = (*snapshot)(nil)

// The renewal's internal principal may run cert.renew and nothing else,
// decided without reading any account or role; a caller merely named
// like it (what an entry could build) is no internal principal and is
// refused as an unknown account.
func TestInternalPrincipal(t *testing.T) {
	s := &snapshot{t: t}
	p := &Policy{Store: s}
	own := map[string]struct {
		op   api.Op
		code string
	}{
		module.RenewPrincipal:     {api.OpCertRenew, policy.ReasonAutoRenew},
		module.ReconcilePrincipal: {api.OpReconcileCorrect, policy.ReasonAutoCorrect},
		module.RotationPrincipal:  {api.OpServiceRedeliver, policy.ReasonSecretRotated},
		module.DiscoveryPrincipal: {api.OpServiceDiscoverySync, policy.ReasonAutoDiscover},
	}
	for principal, want := range own {
		in := module.InternalCaller(principal)
		d, _, err := explain(p, in, want.op, policy.Internal, policy.Resource{})
		if err != nil || !d.Allow || d.ReasonCode != want.code || d.Rule != "internal/"+principal {
			t.Fatalf("%s %s: %+v %v", principal, want.op, d, err)
		}
		// every other operation, the other principals' included, is denied
		for op := range api.Ops {
			if op == want.op {
				continue
			}
			if d, _, err := explain(p, in, op, policy.AdminOnly, policy.Resource{}); err != nil || d.Allow || d.ReasonCode != policy.ReasonInternalOp {
				t.Errorf("%s ran %s: %+v %v", principal, op, d, err)
			}
		}
		fake := module.Caller{User: principal, Roles: []string{policy.RoleAdmin}, Via: "system"}
		if fake.Internal() != "" {
			t.Fatal("a caller literal carries an internal principal")
		}
	}
	if s.reads != 0 {
		t.Fatalf("an internal decision read the store %d times", s.reads)
	}
	if d, _, err := explain(p, module.InternalCaller("system:other"), api.OpCertRenew, policy.Internal, policy.Resource{}); err != nil || d.Allow {
		t.Fatalf("an unknown principal: %+v %v", d, err)
	}
	s.gone = true
	fake := module.Caller{User: module.ReconcilePrincipal, Roles: []string{policy.RoleAdmin}, Via: "system"}
	if d, _, err := explain(p, fake, api.OpReconcileCorrect, policy.Internal, policy.Resource{}); err != nil || d.Allow {
		t.Fatalf("a caller named like the principal: %+v %v", d, err)
	}
}

// explain decides like the dispatcher does, with the rule trace.
func explain(p *Policy, c module.Caller, op api.Op, class policy.Class, res policy.Resource) (policy.Decision, []policy.Step, error) {
	d, trace := p.Snapshot(context.Background(), c).Decide(op, class, res)
	return d, trace, nil
}
