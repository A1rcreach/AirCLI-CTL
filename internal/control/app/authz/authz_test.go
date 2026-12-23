package authz

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time { return c.t }

type fakeRepo struct {
	rev      int64
	accounts map[string]port.Account
	grants   map[string][]port.AccessGrant
	versions map[string]port.RoleVersion
	groups   map[string][]string
	attrs    map[string]map[string]string
	err      error
}

func (f *fakeRepo) Read(_ context.Context, fn func(Repo) error) error {
	if f.err != nil {
		return f.err
	}
	return fn(f)
}
func (f *fakeRepo) Write(_ context.Context, fn func(Repo) error) error { return fn(f) }
func (f *fakeRepo) AuthzRevision() (int64, error)                      { return f.rev, nil }
func (f *fakeRepo) Account(user string) (port.Account, error) {
	a, ok := f.accounts[user]
	if !ok {
		return port.Account{}, fault.NotFound
	}
	return a, nil
}
func (f *fakeRepo) GrantsOf(account string) ([]port.AccessGrant, error) {
	return f.grants[account], nil
}
func (f *fakeRepo) Current(roles []string) ([]port.RoleVersion, error) {
	var out []port.RoleVersion
	for _, r := range roles {
		if v, ok := f.versions[r]; ok {
			out = append(out, v)
		}
	}
	return out, nil
}
func (f *fakeRepo) GroupsOf(account string) ([]string, error) { return f.groups[account], nil }
func (f *fakeRepo) AttrsOf(account string) (map[string]string, error) {
	return f.attrs[account], nil
}

type staticMetas map[string]schema.ActionMeta

func (m staticMetas) OpMetas(context.Context) (map[string]schema.ActionMeta, error) { return m, nil }

func testMetas() staticMetas {
	return staticMetas{
		"service.list":    {Name: "service.list", Mode: schema.ModeAuthorized, Collection: true, ItemAction: "service.show"},
		"service.show":    {Name: "service.show", Mode: schema.ModeAuthorized, DeclaredFields: []string{"name", "state"}},
		"service.restart": {Name: "service.restart", Mode: schema.ModeAuthorized},
		"system.health":   {Name: "system.health", Mode: schema.ModeAnonymous},
		"identity.whoami": {Name: "identity.whoami", Mode: schema.ModeSelf},
		"cert.renew":      {Name: "cert.renew", Mode: schema.ModeInternal},
		"account.show":    {Name: "account.show", Mode: schema.ModeAuthorized, AllowedRelations: []string{"owner"}},
	}
}

func TestSnapshotDecideRoleAndLocalNode(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	repo := &fakeRepo{
		rev: 7,
		accounts: map[string]port.Account{
			"alice": {User: "alice"},
		},
		grants: map[string][]port.AccessGrant{
			"alice": {{ID: "g1", Account: "alice", Source: port.GrantRole, Role: "ops"}},
		},
		versions: map[string]port.RoleVersion{
			"ops": {
				Role:    "ops",
				Version: 3,
				Rules: []spi.Rule{{
					Effect:  spi.EffectAllow,
					Actions: []string{"service.restart"},
					When:    []expr.Cond{expr.Eq("context.node", "local")}, Fields: schema.AllFields(),
				}},
			},
		},
	}
	p := &Policy{
		Store:     repo,
		Clock:     clk,
		Metas:     testMetas(),
		LocalNode: func() string { return "node-hub-1" },
	}
	snap := p.Snapshot(context.Background(), module.Caller{User: "alice", Via: "cli"})
	d := snap.Decide(DecideRequest{
		Op:        api.OpServiceRestart,
		Resource:  module.NamedResource(module.Service, "web"),
		NodeID:    "node-hub-1",
		NodeLocal: true,
	})
	if !d.Allow || d.Rule != "role/ops@3" || d.Revision != 7 || d.ReasonCode != ReasonRole {
		t.Fatalf("got %+v", d)
	}
	if !slices.Equal(d.Roles, []string{"role/ops@3"}) {
		t.Fatalf("roles = %v", d.Roles)
	}
}

func TestSnapshotRefusalStates(t *testing.T) {
	repo := &fakeRepo{
		rev: 7,
		accounts: map[string]port.Account{
			"off": {User: "off", Disabled: true},
		},
	}
	p := &Policy{Store: repo, Clock: &fakeClock{t: time.Unix(1000, 0)}, Metas: testMetas()}
	for _, tc := range []struct {
		user string
		want string
	}{
		{"off", ReasonAccountDisabled},
		{"gone", ReasonAccountDeleted},
	} {
		snap := p.Snapshot(context.Background(), module.Caller{User: tc.user, Via: "cli"})
		d, trace := snap.Explain(DecideRequest{Op: api.OpServiceShow, Resource: module.NamedResource(module.Service, "web")})
		if d.Allow || d.ReasonCode != tc.want || d.Revision != 7 || len(trace) == 0 {
			t.Fatalf("%s: got dec=%+v trace=%+v", tc.user, d, trace)
		}
	}
	repo.err = errors.New("db down")
	snap := p.Snapshot(context.Background(), module.Caller{User: "alice", Via: "cli"})
	d := snap.Decide(DecideRequest{Op: api.OpServiceShow})
	if d.Allow || d.ReasonCode != ReasonAuthzUnavailable {
		t.Fatalf("db err: got %+v", d)
	}
}

func TestStillValidFastPathAndTransition(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	repo := &fakeRepo{
		rev:      5,
		accounts: map[string]port.Account{"bob": {User: "bob"}},
		grants: map[string][]port.AccessGrant{
			"bob": {{
				ID:       "tmp1",
				Account:  "bob",
				Source:   port.GrantTemporary,
				NotAfter: 1060,
				Rules:    []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"service.show"}, Fields: schema.AllFields()}},
			}},
		},
	}
	p := &Policy{Store: repo, Clock: clk, Metas: testMetas()}
	caller := module.Caller{User: "bob", Via: "cli"}
	req := DecideRequest{Op: api.OpServiceShow, Resource: module.NamedResource(module.Service, "web")}
	snap := p.Snapshot(context.Background(), caller)
	if snap.NextTransitionAt() != 1060 {
		t.Fatalf("nextTransition = %d, want 1060", snap.NextTransitionAt())
	}

	// Within window and same revision -> O(1) fast path, changed == false.
	nextSnap, dec, changed, err := p.StillValid(context.Background(), snap, req)
	if err != nil || changed || !dec.Allow {
		t.Fatalf("fast path: changed=%v dec=%+v err=%v", changed, dec, err)
	}

	// Advance past expiry -> withdrawn!
	clk.t = time.Unix(1060, 0)
	_, dec, changed, err = p.StillValid(context.Background(), nextSnap, req)
	if err == nil || !changed || dec.Allow {
		t.Fatalf("after expiry: expected denied, got changed=%v dec=%+v err=%v", changed, dec, err)
	}
}

func TestTokenScopesAttenuationAndDelegation(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	repo := &fakeRepo{
		rev:      1,
		accounts: map[string]port.Account{"alice": {User: "alice"}},
		grants: map[string][]port.AccessGrant{
			"alice": {{ID: "g-adm", Account: "alice", Source: port.GrantRole, Role: port.RoleAdmin}},
		},
	}
	p := &Policy{Store: repo, Clock: clk, Metas: testMetas(), LocalNode: func() string { return "hub-1" }}
	caller := module.Caller{
		User: "alice",
		Via:  "token",
		TokenScopes: &module.TokenScopes{
			Ops:      []string{"service.show"},
			Nodes:    []string{"local"},
			Services: []string{"api"},
		},
	}
	snap := p.Snapshot(context.Background(), caller)

	// Allowed on matching service & node.
	if d := snap.Decide(DecideRequest{Op: api.OpServiceShow, Resource: module.NamedResource(module.Service, "api"), NodeID: "hub-1", NodeLocal: true}); !d.Allow {
		t.Fatalf("expected allowed, got %+v", d)
	}
	// Denied on different service.
	if d := snap.Decide(DecideRequest{Op: api.OpServiceShow, Resource: module.NamedResource(module.Service, "db"), NodeID: "hub-1", NodeLocal: true}); d.Allow || d.ReasonCode != ReasonDenied {
		t.Fatalf("expected denied for other service, got %+v", d)
	}
	// Delegation beyond token scope must fail.
	err := p.AuthorizeGrantInTx(context.Background(), repo, caller, []spi.Rule{
		{Effect: spi.EffectAllow, Actions: []string{"service.restart"}, Fields: schema.AllFields()},
	}, expr.Window{}, testMetas())
	if err == nil {
		t.Fatal("expected delegation escalation beyond token scope to fail")
	}
	// Root without token scopes can delegate anything.
	if err := p.AuthorizeGrantInTx(context.Background(), repo, module.Caller{User: did.Root, Via: "cli"}, []spi.Rule{
		{Effect: spi.EffectAllow, Actions: []string{"service.restart"}, Fields: schema.AllFields()},
	}, expr.Window{}, testMetas()); err != nil {
		t.Fatalf("root delegation failed: %v", err)
	}
}

type countingMetas struct {
	calls int
	m     map[string]schema.ActionMeta
}

func (c *countingMetas) OpMetas(context.Context) (map[string]schema.ActionMeta, error) {
	c.calls++
	return c.m, nil
}

type countingRepo struct {
	fakeRepo
	currentCalls int
}

func (r *countingRepo) Read(_ context.Context, fn func(Repo) error) error {
	if r.err != nil {
		return r.err
	}
	return fn(r)
}

func (r *countingRepo) Current(roles []string) ([]port.RoleVersion, error) {
	r.currentCalls++
	return r.fakeRepo.Current(roles)
}

func TestSingletonEngineFieldsAndSingleCurrentQuery(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	cm := &countingMetas{m: testMetas()}
	fieldsCalls := 0
	repo := &countingRepo{
		fakeRepo: fakeRepo{
			rev:      3,
			accounts: map[string]port.Account{"alice": {User: "alice"}},
			grants: map[string][]port.AccessGrant{
				"alice": {{ID: "g-role", Account: "alice", Source: port.GrantRole, Role: "viewer"}},
			},
			versions: map[string]port.RoleVersion{
				"viewer": {
					Role:    "viewer",
					Version: 1,
					Rules:   []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"service.show"}, Fields: schema.SomeFields("name")}},
				},
			},
		},
	}
	p := &Policy{
		Store: repo,
		Clock: clk,
		Metas: cm,
		Fields: func() map[string][]string {
			fieldsCalls++
			return map[string][]string{"service.show": {"name", "env"}}
		},
	}
	if err := p.Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}
	caller := module.Caller{User: "alice", Via: "cli"}
	for i := 0; i < 3; i++ {
		snap := p.Snapshot(context.Background(), caller)
		d := snap.Decide(DecideRequest{Op: api.OpServiceShow, Resource: module.NamedResource(module.Service, "web")})
		if !d.Allow || !d.Fields.Allows("name") || d.Fields.Allows("env") {
			t.Fatalf("iter %d: unexpected decision %+v", i, d)
		}
	}
	if cm.calls != 1 {
		t.Fatalf("OpMetas called %d times, want 1 (singleton engine)", cm.calls)
	}
	if fieldsCalls != 1 {
		t.Fatalf("Fields called %d times, want 1 (singleton engine)", fieldsCalls)
	}
	if repo.currentCalls != 3 {
		t.Fatalf("Repo.Current called %d times across 3 snapshots, want 3 (1 per snapshot, no double query)", repo.currentCalls)
	}
}

func TestTokenScopesDelegationPreventsCrossKindAndStillValidBlocksEmptyNode(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	metas := testMetas()
	metas["node.show"] = schema.ActionMeta{Name: "node.show", Mode: schema.ModeAuthorized, Effect: schema.EffectRead}
	metas["system.status"] = schema.ActionMeta{Name: "system.status", Mode: schema.ModeAuthorized, Effect: schema.EffectRead}
	repo := &fakeRepo{
		rev:      1,
		accounts: map[string]port.Account{"alice": {User: "alice"}},
		grants: map[string][]port.AccessGrant{
			"alice": {{ID: "g-adm", Account: "alice", Source: port.GrantRole, Role: port.RoleAdmin}},
		},
	}
	p := &Policy{Store: repo, Clock: clk, Metas: testMetasMap(metas), LocalNode: func() string { return "hub-1" }}

	// 1. Service-scoped token must NOT delegate node.show with resource.name == "api" (cross-kind escalation).
	svcTok := module.Caller{
		User: "alice",
		Via:  "token",
		TokenScopes: &module.TokenScopes{
			Ops:      []string{"service.show", "node.show"},
			Services: []string{"api"},
		},
	}
	if err := p.AuthorizeGrantInTx(context.Background(), repo, svcTok, []spi.Rule{
		{Effect: spi.EffectAllow, Actions: []string{"node.show"}, When: []expr.Cond{expr.Eq("resource.name", "api")}, Fields: schema.AllFields()},
	}, expr.Window{}, metas); err == nil {
		t.Fatal("service-scoped token delegated node.show without resource.kind==service")
	}
	// Delegating service.show with explicit resource.kind=="service" && resource.name=="api" succeeds.
	if err := p.AuthorizeGrantInTx(context.Background(), repo, svcTok, []spi.Rule{
		{Effect: spi.EffectAllow, Actions: []string{"service.show"}, When: []expr.Cond{
			expr.Eq("resource.kind", module.Service),
			expr.Eq("resource.name", "api"),
		}, Fields: schema.AllFields()},
	}, expr.Window{}, metas); err != nil {
		t.Fatalf("service-scoped token valid delegation failed: %v", err)
	}

	// 2. Node-scoped token calling StillValid on empty-node hub-global op must fail closed.
	nodeTok := module.Caller{
		User: "alice",
		Via:  "token",
		TokenScopes: &module.TokenScopes{
			Ops:   []string{"system.status"},
			Nodes: []string{"hub-1"},
		},
	}
	snap := p.Snapshot(context.Background(), nodeTok)
	_, dec, changed, err := p.StillValid(context.Background(), snap, DecideRequest{
		Op:        api.OpSystemStatus,
		Resource:  module.SystemResourceValue(),
		NodeID:    "",
		NodeLocal: false,
	})
	if err == nil || !changed || dec.Allow || dec.ReasonCode != ReasonDenied {
		t.Fatalf("StillValid must fail closed for node-scoped token on empty node: changed=%v dec=%+v err=%v", changed, dec, err)
	}
}

func TestStillValidInternalPrincipalChecksAllowlist(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	metas := testMetas()
	metas[string(api.OpCertRenew)] = schema.ActionMeta{Name: string(api.OpCertRenew), Mode: schema.ModeInternal, Effect: schema.EffectWrite}
	repo := &fakeRepo{rev: 1}
	p := &Policy{Store: repo, Clock: clk, Metas: testMetasMap(metas)}
	caller := module.InternalCaller(module.RenewPrincipal)
	snap := p.Snapshot(context.Background(), caller)

	// Allowed op for RenewPrincipal passes StillValid.
	_, dec, changed, err := p.StillValid(context.Background(), snap, DecideRequest{Op: api.OpCertRenew})
	if err != nil || changed || !dec.Allow {
		t.Fatalf("expected RenewPrincipal allowed on cert.renew, got changed=%v dec=%+v err=%v", changed, dec, err)
	}
	// Disallowed op for RenewPrincipal is denied by StillValid (no blind Allow shortcut).
	_, dec, changed, err = p.StillValid(context.Background(), snap, DecideRequest{Op: api.OpServiceShow})
	if err == nil || !changed || dec.Allow {
		t.Fatalf("expected RenewPrincipal denied on service.show, got changed=%v dec=%+v err=%v", changed, dec, err)
	}
}

type testMetasMap map[string]schema.ActionMeta

func (m testMetasMap) OpMetas(context.Context) (map[string]schema.ActionMeta, error) { return m, nil }
