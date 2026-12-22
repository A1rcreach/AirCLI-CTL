package authz

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

type fixedClock int64

func (c fixedClock) Now() time.Time { return time.Unix(int64(c), 0) }

type staticMetas map[string]policy.OpMeta

func (m staticMetas) OpMetas(context.Context) (map[string]policy.OpMeta, error) { return m, nil }

// snapshot is a ctl.db stand-in that counts its read transactions and
// fails any read made outside one.
type snapshot struct {
	reads          int
	open           bool
	disabled, gone bool
	grants         []policy.Grant
	versions       []policy.Version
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
		return port.Account{}, fault.New(fault.NotFound, "no account %s", user)
	}
	return port.Account{User: user, Disabled: s.disabled}, nil
}
func (s *snapshot) GrantsOf(string) ([]policy.Grant, error) {
	s.in()
	if s.grants != nil {
		return s.grants, nil
	}
	return []policy.Grant{{ID: "g1", Account: "bob", Source: policy.GrantRole, Role: "ops"}}, nil
}
func (s *snapshot) Current([]string) ([]policy.Version, error) {
	s.in()
	if s.versions != nil {
		return s.versions, nil
	}
	return []policy.Version{{Role: "ops", Version: 3, Rules: []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{"host_user.list"}}}}}, nil
}
func (s *snapshot) GroupsOf(string) ([]string, error) { s.in(); return nil, nil }
func (s *snapshot) AttrsOf(string) (map[string]string, error) {
	s.in()
	return map[string]string{}, nil
}

func TestEvaluateSingleSnapshot(t *testing.T) {
	s := &snapshot{t: t}
	p := &Policy{Store: s, Clock: fixedClock(100)}
	c := module.Caller{User: "bob"}
	d, _ := p.Snapshot(context.Background(), c).Decide(DecideRequest{
		Op:   api.OpHostUserList,
		Meta: policy.OpMeta{Mode: policy.ModeAuthorized},
	})
	if !d.Allow || d.Rule != "role/ops@3" || d.Revision != 7 {
		t.Fatalf("decision %+v", d)
	}
	if s.reads != 1 {
		t.Fatalf("%d read transactions", s.reads)
	}
	if !slices.Equal(d.Roles, []string{"role/ops@3"}) || d.ReasonCode != policy.ReasonRole {
		t.Fatalf("roles %v reason %s", d.Roles, d.ReasonCode)
	}
}

func TestExplainAccountReasons(t *testing.T) {
	for _, c := range []struct {
		s    *snapshot
		want string
	}{{&snapshot{t: t, disabled: true}, policy.ReasonAccountDisabled}, {&snapshot{t: t, gone: true}, policy.ReasonAccountDeleted}} {
		p := &Policy{Store: c.s, Clock: fixedClock(100)}
		d, trace := p.Snapshot(context.Background(), module.Caller{User: "bob"}).Decide(DecideRequest{
			Op:   api.OpHostUserList,
			Meta: policy.OpMeta{Mode: policy.ModeAuthorized},
		})
		if d.Allow || d.ReasonCode != c.want || d.Revision != 7 || len(trace) != 1 {
			t.Errorf("want %s: %+v %v", c.want, d, trace)
		}
	}
}

var _ port.UnitOfWork[Repo] = (*snapshot)(nil)

func TestInternalPrincipal(t *testing.T) {
	s := &snapshot{t: t}
	p := &Policy{Store: s, Clock: fixedClock(100)}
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
		d, _ := p.Snapshot(context.Background(), in).Decide(DecideRequest{Op: want.op, Meta: policy.OpMeta{Mode: policy.ModeInternal}})
		if !d.Allow || d.ReasonCode != want.code || d.Rule != "internal/"+principal {
			t.Fatalf("%s %s: %+v", principal, want.op, d)
		}
		for op := range api.Ops {
			if op == want.op {
				continue
			}
			if d, _ := p.Snapshot(context.Background(), in).Decide(DecideRequest{Op: op, Meta: policy.OpMeta{Mode: policy.ModeAuthorized}}); d.Allow || d.ReasonCode != policy.ReasonInternalOp {
				t.Errorf("%s ran %s: %+v", principal, op, d)
			}
		}
		fake := module.Caller{User: principal, Via: "system"}
		if fake.Internal() != "" {
			t.Fatal("a caller literal carries an internal principal")
		}
	}
	if s.reads != 0 {
		t.Fatalf("an internal decision read the store %d times", s.reads)
	}
	if d, _ := p.Snapshot(context.Background(), module.InternalCaller("system:other")).Decide(DecideRequest{Op: api.OpCertRenew, Meta: policy.OpMeta{Mode: policy.ModeInternal}}); d.Allow {
		t.Fatalf("an unknown principal: %+v", d)
	}
	s.gone = true
	fake := module.Caller{User: module.ReconcilePrincipal, Via: "system"}
	if d, _ := p.Snapshot(context.Background(), fake).Decide(DecideRequest{Op: api.OpReconcileCorrect, Meta: policy.OpMeta{Mode: policy.ModeInternal}}); d.Allow {
		t.Fatalf("a caller named like the principal: %+v", d)
	}
}

func TestNodeScopedTokenAllowsLocalNode(t *testing.T) {
	s := &snapshot{
		t: t,
		grants: []policy.Grant{{
			ID:      "g-node",
			Account: "bob",
			Source:  policy.GrantDirect,
			Rules: []policy.Rule{{
				Effect: policy.EffectAllow,
				Ops:    []string{"host_user.list"},
				When:   []policy.Cond{policy.InStr("context.node", "hub-1")},
			}},
		}},
	}
	p := &Policy{
		Store:     s,
		Clock:     fixedClock(100),
		LocalNode: func() string { return "hub-1" },
	}
	caller := module.Caller{
		User:        "bob",
		Via:         "web",
		TokenScopes: &module.TokenScopes{Nodes: []string{"hub-1"}},
	}
	snap := p.Snapshot(context.Background(), caller)
	meta := policy.OpMeta{Mode: policy.ModeAuthorized}
	for _, nodeID := range []string{"", "local"} {
		d, _ := snap.Decide(DecideRequest{
			Op:         api.OpHostUserList,
			Meta:       meta,
			NodeID:     nodeID,
			NodeLocal:  true,
			Collection: true,
		})
		if !d.Allow {
			t.Fatalf("expected context.node hub-1 to allow local alias %q, got %+v", nodeID, d)
		}
	}
	d2, _ := snap.Decide(DecideRequest{
		Op:         api.OpHostUserList,
		Meta:       meta,
		NodeID:     "spoke-2",
		NodeLocal:  true,
		Collection: true,
	})
	if d2.Allow {
		t.Fatalf("expected node-scoped token for hub-1 to deny spoke-2, got %+v", d2)
	}
}

func TestLocalAliasTokenNodesAllowLocalRequest(t *testing.T) {
	s := &snapshot{t: t}
	p := &Policy{
		Store:     s,
		Clock:     fixedClock(100),
		LocalNode: func() string { return "hub-1" },
	}
	caller := module.Caller{
		User:        "bob",
		Via:         "web",
		TokenScopes: &module.TokenScopes{Nodes: []string{"local"}},
	}
	d, _ := p.Snapshot(context.Background(), caller).Decide(DecideRequest{
		Op:         api.OpHostUserList,
		Meta:       policy.OpMeta{Mode: policy.ModeAuthorized},
		NodeLocal:  true,
		Collection: true,
	})
	if !d.Allow {
		t.Fatalf("expected token nodes=[local] to allow the local node hub-1, got %+v", d)
	}
}

func TestLocalAliasPreservedAcrossHubLifecycle(t *testing.T) {
	// Stored rule and token both declare "local" (not rewritten on write).
	// Switching LocalNode from "local" -> "hub-uuid-1" -> "local" must keep both working.
	s := &snapshot{
		t: t,
		grants: []policy.Grant{{
			ID:      "g-local",
			Account: "bob",
			Source:  policy.GrantDirect,
			Rules: []policy.Rule{{
				Effect: policy.EffectAllow,
				Ops:    []string{"host_user.list"},
				When:   []policy.Cond{policy.EqStr("context.node", "local")},
			}},
		}},
	}
	current := "local"
	p := &Policy{
		Store:     s,
		Clock:     fixedClock(100),
		LocalNode: func() string { return current },
	}
	caller := module.Caller{
		User:        "bob",
		Via:         "web",
		TokenScopes: &module.TokenScopes{Nodes: []string{"local"}},
	}
	meta := policy.OpMeta{Mode: policy.ModeAuthorized}
	for _, stage := range []string{"local", "hub-uuid-1", "local"} {
		current = stage
		snap := p.Snapshot(context.Background(), caller)
		for _, alias := range []string{"", "local", stage} {
			d, _ := snap.Decide(DecideRequest{
				Op:         api.OpHostUserList,
				Meta:       meta,
				NodeID:     alias,
				NodeLocal:  true,
				Collection: true,
			})
			if !d.Allow {
				t.Fatalf("stage=%s alias=%q: expected allow, got %+v", stage, alias, d)
			}
		}
		if d, _ := snap.Decide(DecideRequest{
			Op:         api.OpHostUserList,
			Meta:       meta,
			NodeID:     "spoke-9",
			NodeLocal:  true,
			Collection: true,
		}); d.Allow {
			t.Fatalf("stage=%s: expected spoke-9 denied, got %+v", stage, d)
		}
	}
}

func TestNormalizeLocalNodeOnlyTouchesExactIdentityOps(t *testing.T) {
	empty := ""
	// Only valid exact identity operators are allowed on context.node
	// (CheckCond, ruleFits, and evalWith reject prefix/lt/gt/le/ge).
	rules := []policy.Rule{{
		Effect: policy.EffectAllow,
		Ops:    []string{"service.list"},
		When: []policy.Cond{
			policy.EqStr("context.node", "local"),
			policy.NeStr("context.node", ""),
			policy.InStr("context.node", "local", "spoke-1"),
		},
	}}
	got := policy.NormalizeLocalNode(rules, "hub-uuid-1")
	when := got[0].When
	if *when[0].Eq.Right.Str != "hub-uuid-1" {
		t.Fatalf("eq local should normalize to hub-uuid-1, got %q", *when[0].Eq.Right.Str)
	}
	if *when[1].Ne.Right.Str != empty {
		t.Fatalf("ne empty must not be rewritten, got %q", *when[1].Ne.Right.Str)
	}
	if !slices.Equal(when[2].In.Right, []string{"hub-uuid-1", "spoke-1"}) {
		t.Fatalf("in local should normalize to hub-uuid-1, got %v", when[2].In.Right)
	}
	// Original slice must remain untouched.
	if *rules[0].When[0].Eq.Right.Str != "local" {
		t.Fatalf("NormalizeLocalNode mutated input slice")
	}
}

func TestAuthorizeGrantInTxEnforcesTokenScopesAndWindow(t *testing.T) {
	metas := staticMetas{
		"service.list":    {Mode: policy.ModeAuthorized},
		"service.restart": {Mode: policy.ModeAuthorized},
	}
	s := &snapshot{
		t: t,
		grants: []policy.Grant{
			{
				ID:        "temp-1",
				Account:   "bob",
				Source:    policy.GrantTemporary,
				NotBefore: 100,
				NotAfter:  500,
				Rules:     []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{"service.list", "service.restart"}}},
			},
		},
	}
	p := &Policy{Store: s, Clock: fixedClock(200), Metas: metas}
	caller := module.Caller{
		User:        "bob",
		Via:         "web",
		TokenScopes: &module.TokenScopes{Ops: []string{"service.list"}},
	}
	s.open = true
	defer func() { s.open = false }()

	// 1. Temporary grant holder cannot mint permanent grant
	err := p.AuthorizeGrantInTx(context.Background(), s, caller, []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{"service.list"}}}, policy.Window{}, metas)
	if err == nil {
		t.Fatal("temporary grant holder must not mint permanent grant")
	}

	// 2. Scoped API token cannot delegate ops outside its TokenScopes
	err = p.AuthorizeGrantInTx(context.Background(), s, caller, []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{"service.restart"}}}, policy.Window{NotBefore: 200, NotAfter: 400}, metas)
	if err == nil {
		t.Fatal("token scoped to service.list must not delegate service.restart")
	}

	// 3. Within both window AND token scopes succeeds
	err = p.AuthorizeGrantInTx(context.Background(), s, caller, []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{"service.list"}}}, policy.Window{NotBefore: 200, NotAfter: 400}, metas)
	if err != nil {
		t.Fatalf("expected attenuated grant within window and token scopes to pass, got %v", err)
	}
}

func TestTokenAllowsMultiServiceAttrSets(t *testing.T) {
	s := &snapshot{
		t: t,
		grants: []policy.Grant{
			{ID: "g1", Account: "bob", Source: policy.GrantDirect, Rules: []policy.Rule{
				{Effect: policy.EffectAllow, Ops: []string{"reconcile.apply"}},
			}},
		},
	}
	p := &Policy{Store: s, Clock: fixedClock(200), Metas: staticMetas{"reconcile.apply": {Mode: policy.ModeAuthorized}}}
	caller := module.Caller{
		User:        "bob",
		Via:         "web",
		TokenScopes: &module.TokenScopes{Services: []string{"pub-a", "pub-b"}},
	}
	snap := p.Snapshot(context.Background(), caller)

	// Plan covering only services in token scope passes even though Resource.Name is "plan".
	allowedRes := policy.Resource{
		Kind: policy.Service,
		Name: "plan p-1",
		AttrSets: []map[string]string{
			{"kind": policy.Service, "name": "pub-a"},
			{"kind": policy.Service, "name": "pub-b"},
		},
	}
	if d, _ := snap.Decide(DecideRequest{Op: "reconcile.apply", Meta: policy.OpMeta{Mode: policy.ModeAuthorized}, Resource: allowedRes, NodeLocal: true}); !d.Allow {
		t.Fatalf("expected in-scope multi-service token allowed, got %+v", d)
	}

	// Plan containing an out-of-scope service is denied.
	deniedRes := policy.Resource{
		Kind: policy.Service,
		Name: "plan p-2",
		AttrSets: []map[string]string{
			{"kind": policy.Service, "name": "pub-a"},
			{"kind": policy.Service, "name": "secret"},
		},
	}
	if d, _ := snap.Decide(DecideRequest{Op: "reconcile.apply", Meta: policy.OpMeta{Mode: policy.ModeAuthorized}, Resource: deniedRes, NodeLocal: true}); d.Allow {
		t.Fatalf("expected out-of-scope multi-service token denied, got %+v", d)
	}

	// AttrSet missing "name" fails closed under services-scoped token.
	missingName := policy.Resource{
		Kind:     policy.Service,
		Name:     "plan p-3",
		AttrSets: []map[string]string{{"kind": policy.Service}},
	}
	if d, _ := snap.Decide(DecideRequest{Op: "reconcile.apply", Meta: policy.OpMeta{Mode: policy.ModeAuthorized}, Resource: missingName, NodeLocal: true}); d.Allow {
		t.Fatalf("expected AttrSet without name denied under services-scoped token, got %+v", d)
	}
}

func TestDecideMultiServiceDenyAny(t *testing.T) {
	s := &snapshot{
		t: t,
		grants: []policy.Grant{
			{ID: "g1", Account: "bob", Source: policy.GrantDirect, Rules: []policy.Rule{
				{Effect: policy.EffectAllow, Ops: []string{"reconcile.apply"}},
				{Effect: policy.EffectDeny, Ops: []string{"reconcile.apply"}, When: []policy.Cond{policy.EqStr("resource.name", "secret")}},
			}},
		},
	}
	p := &Policy{Store: s, Clock: fixedClock(200), Metas: staticMetas{"reconcile.apply": {Mode: policy.ModeAuthorized}}}
	snap := p.Snapshot(context.Background(), module.Caller{User: "bob", Via: "web"})

	mixed := policy.Resource{
		Kind: policy.Service,
		Name: "plan",
		AttrSets: []map[string]string{
			{"kind": policy.Service, "name": "pub-a"},
			{"kind": policy.Service, "name": "secret"},
		},
	}
	if d, _ := snap.Decide(DecideRequest{Op: "reconcile.apply", Meta: policy.OpMeta{Mode: policy.ModeAuthorized}, Resource: mixed, NodeLocal: true}); d.Allow || d.ReasonCode != policy.ReasonDenied {
		t.Fatalf("expected mixed multi-service plan denied by single-service deny, got %+v", d)
	}
	pubOnly := policy.Resource{
		Kind: policy.Service,
		Name: "plan",
		AttrSets: []map[string]string{
			{"kind": policy.Service, "name": "pub-a"},
		},
	}
	if d, _ := snap.Decide(DecideRequest{Op: "reconcile.apply", Meta: policy.OpMeta{Mode: policy.ModeAuthorized}, Resource: pubOnly, NodeLocal: true}); !d.Allow {
		t.Fatalf("expected pub-only plan allowed, got %+v", d)
	}
}
