package jit

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	djit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/jit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/lease"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

type memJITRepo struct {
	mu          sync.Mutex
	grants      map[string]djit.Grant
	failPutWhen func(g djit.Grant) error
}

func (r *memJITRepo) Read(_ context.Context, fn func(Repo) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return fn(r)
}
func (r *memJITRepo) Write(_ context.Context, fn func(Repo) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return fn(r)
}
func (r *memJITRepo) JITGrantGet(id string) (djit.Grant, bool, error) {
	g, ok := r.grants[id]
	return g, ok, nil
}
func (r *memJITRepo) JITGrantPut(g djit.Grant) error {
	if r.failPutWhen != nil {
		if err := r.failPutWhen(g); err != nil {
			return err
		}
	}
	if r.grants == nil {
		r.grants = map[string]djit.Grant{}
	}
	r.grants[g.ID] = g
	return nil
}
func (r *memJITRepo) JITGrantList(nodeID string) ([]djit.Grant, error) {
	var out []djit.Grant
	for _, g := range r.grants {
		if nodeID == "" || g.NodeID == nodeID {
			out = append(out, g)
		}
	}
	return out, nil
}
func (r *memJITRepo) JITGrantNeedsReconcile(now int64) ([]djit.Grant, error) {
	var out []djit.Grant
	for _, g := range r.grants {
		if g.NeedsReconcile(now) {
			out = append(out, g)
		}
	}
	return out, nil
}

type fakeEscalator struct {
	mu         sync.Mutex
	granted    int
	revoked    int
	lastExpiry time.Time
	grantErr   error
	revokeErr  error
}

func (e *fakeEscalator) GrantSudo(_ context.Context, _, _ string, expiresAt time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.grantErr != nil {
		return e.grantErr
	}
	e.granted++
	e.lastExpiry = expiresAt
	return nil
}
func (e *fakeEscalator) RevokeSudo(context.Context, string, string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.revokeErr != nil {
		return e.revokeErr
	}
	e.revoked++
	return nil
}

// allAccountsActive is the explicit account check fixtures wire, mirroring
// production; a nil AccountActive fails closed.
func allAccountsActive(context.Context, string) (bool, error) { return true, nil }

// knownNodes is a directory stub: "n1" and "n2" are enrolled nodes.
func knownNodes(_ context.Context, nodeID string) error {
	switch nodeID {
	case "", "local", "n1", "n2":
		return nil
	case "revoked-node":
		return fault.User(fault.Denied, "err.detail.node.revoked", nil, "node revoked")
	}
	return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": nodeID}, "node %s not found", nodeID)
}

func TestJITGrantAndExpirySweep(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	esc := &fakeEscalator{}
	repo := &memJITRepo{}
	m := &Module{
		Env:           module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store:         repo,
		Escalator:     esc,
		BindingAlive:  func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:   knownNodes,
		AccountActive: allAccountsActive,
	}

	ctx := context.Background()
	g, err := m.RequestGrant(ctx, "n1", "alice", "ops", "emergency debug", djit.Binding{Kind: djit.BindingLogin, ID: "sess-alice"}, 120)
	if err != nil || g.State != djit.StateActive || esc.granted != 1 {
		t.Fatalf("RequestGrant: %+v %v", g, err)
	}
	if esc.lastExpiry.Unix() != 1700000120 {
		t.Fatalf("expected expiresAt 1700000120, got %d", esc.lastExpiry.Unix())
	}
	if n, err := m.SweepExpired(ctx); err != nil || n != 0 {
		t.Fatalf("early sweep: %d %v", n, err)
	}
	clk.Advance(120 * time.Second)
	if n, err := m.SweepExpired(ctx); err != nil || n != 1 || esc.revoked != 1 {
		t.Fatalf("expired sweep: n=%d revoked=%d err=%v", n, esc.revoked, err)
	}
	got, ok, _ := repo.JITGrantGet(g.ID)
	if !ok || got.State != djit.StateExpired {
		t.Fatalf("grant state after sweep: %+v", got)
	}
}

func TestJITRevokeDisconnectListAndValidation(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	esc := &fakeEscalator{}
	repo := &memJITRepo{}
	m := &Module{
		Env:           module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store:         repo,
		Escalator:     esc,
		BindingAlive:  func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:   knownNodes,
		AccountActive: allAccountsActive,
	}
	ctx := context.Background()

	if _, err := m.RequestGrant(ctx, "", "alice", "ops", "missing node", djit.Binding{Kind: djit.BindingLogin, ID: "sess-alice"}, 120); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("empty node_id err=%v, want Invalid", err)
	}
	if _, err := m.RequestGrant(ctx, "n1", "alice", "ops", "bad ttl", djit.Binding{Kind: djit.BindingLogin, ID: "sess-alice"}, -1); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("negative ttl err=%v, want Invalid", err)
	}

	g1, err := m.RequestGrant(ctx, "n1", "alice", "ops", "debug", djit.Binding{Kind: djit.BindingLogin, ID: "sess-alice"}, 120)
	if err != nil {
		t.Fatal(err)
	}
	g2, err := m.RequestGrant(ctx, "n1", "bob", "ops", "debug2", djit.Binding{Kind: djit.BindingLogin, ID: "sess-bob"}, 120)
	if err != nil {
		t.Fatal(err)
	}

	res, err := m.opList(module.TypedCall[api.JITGrantListParams]{Call: &module.Call{Ctx: ctx}, Params: &api.JITGrantListParams{NodeID: "n1"}})
	if err != nil {
		t.Fatal(err)
	}
	items, ok := res.([]api.JITGrantInfo)
	if !ok || len(items) != 2 {
		t.Fatalf("opList=%+v err=%v", res, err)
	}

	if err := m.RevokeGrant(ctx, "missing-id"); fault.KindOf(err) != fault.NotFound {
		t.Fatalf("missing RevokeGrant err=%v, want NotFound", err)
	}
	if err := m.RevokeGrant(ctx, g1.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.RevokeGrant(ctx, g1.ID); err != nil || esc.revoked != 0 {
		t.Fatalf("overlapping grant must keep sudoers drop-in alive: err=%v revoked=%d", err, esc.revoked)
	}
	got1, _, _ := repo.JITGrantGet(g1.ID)
	if got1.State != djit.StateRevoked || got1.RevokedAt == 0 {
		t.Fatalf("g1 state=%+v", got1)
	}

	// RevokeBySession revokes only grants bound to bob's session and calls RevokeSudo once.
	if err := m.RevokeBinding(ctx, djit.BindingLogin, "sess-bob"); err != nil {
		t.Fatal(err)
	}
	got2, _, _ := repo.JITGrantGet(g2.ID)
	if got2.State != djit.StateRevoked || esc.revoked != 1 {
		t.Fatalf("g2 after disconnect: %+v revoked=%d", got2, esc.revoked)
	}
}

func TestJITActivateFailureTriggersCompensationAndReconcile(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	dbErr := errors.New("sqlite busy on activate")
	revokeErr := errors.New("host agent unreachable")
	esc := &fakeEscalator{revokeErr: revokeErr}
	repo := &memJITRepo{
		failPutWhen: func(g djit.Grant) error {
			if g.State == djit.StateActive {
				return dbErr
			}
			return nil
		},
	}
	m := &Module{
		Env:           module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store:         repo,
		Escalator:     esc,
		BindingAlive:  func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:   knownNodes,
		AccountActive: allAccountsActive,
	}

	ctx := context.Background()
	_, err := m.RequestGrant(ctx, "n1", "alice", "ops", "incident", djit.Binding{Kind: djit.BindingLogin, ID: "sess-alice"}, 120)
	if err == nil {
		t.Fatal("expected error when DB activation and compensation revoke fail")
	}
	if !errors.Is(err, dbErr) || !errors.Is(err, revokeErr) {
		t.Fatalf("compensation error must not be swallowed; got: %v", err)
	}
	if esc.granted != 1 || esc.revoked != 0 {
		t.Fatalf("unexpected escalator counts: granted=%d revoked=%d", esc.granted, esc.revoked)
	}

	// Lease must remain in StateRevoking in both DB and lease.Store for reconciliation.
	pending := m.leaseStore().PendingRevokes()
	if len(pending) != 1 || pending[0].State != lease.StateRevoking {
		t.Fatalf("expected 1 pending revoke in lease store, got %+v", pending)
	}
	got, ok, _ := repo.JITGrantGet(pending[0].LeaseID)
	if !ok || got.State != djit.StateRevoking {
		t.Fatalf("expected DB grant in revoking state, got %+v (ok=%v)", got, ok)
	}

	// First sweep while host is still unreachable returns error and keeps revoking.
	if n, err := m.SweepExpired(ctx); n != 0 || !errors.Is(err, revokeErr) {
		t.Fatalf("sweep while host down: n=%d err=%v", n, err)
	}

	// Once host recovers, SweepExpired finishes revocation and transitions to revoked.
	esc.revokeErr = nil
	if n, err := m.SweepExpired(ctx); err != nil || n != 1 || esc.revoked != 1 {
		t.Fatalf("reconcile after recovery: n=%d revoked=%d err=%v", n, esc.revoked, err)
	}
	got, _, _ = repo.JITGrantGet(pending[0].LeaseID)
	if got.State != djit.StateRevoked {
		t.Fatalf("expected DB grant revoked after reconcile, got %+v", got)
	}
	if rem := m.leaseStore().PendingRevokes(); len(rem) != 0 {
		t.Fatalf("expected 0 pending revokes after reconcile, got %+v", rem)
	}
}

func TestJITRevokeBySessionPropagatesFailureAndReconciles(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	esc := &fakeEscalator{}
	repo := &memJITRepo{}
	m := &Module{
		Env:           module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store:         repo,
		Escalator:     esc,
		BindingAlive:  func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:   knownNodes,
		AccountActive: allAccountsActive,
	}
	ctx := context.Background()
	g, err := m.RequestGrant(ctx, "n1", "alice", "ops", "debug", djit.Binding{Kind: djit.BindingLogin, ID: "sess-alice"}, 120)
	if err != nil {
		t.Fatal(err)
	}

	revokeErr := errors.New("disconnect host error")
	esc.revokeErr = revokeErr
	err = m.RevokeBinding(ctx, djit.BindingLogin, "sess-alice")
	if !errors.Is(err, revokeErr) {
		t.Fatalf("RevokeBySession must propagate error, got %v", err)
	}
	got, _, _ := repo.JITGrantGet(g.ID)
	if got.State != djit.StateRevoking {
		t.Fatalf("expected revoking state after failed disconnect revoke, got %+v", got)
	}

	// Background sweep retries once host recovers.
	esc.revokeErr = nil
	if n, err := m.SweepExpired(ctx); err != nil || n != 1 || esc.revoked != 1 {
		t.Fatalf("sweep after disconnect failure: n=%d revoked=%d err=%v", n, esc.revoked, err)
	}
	got, _, _ = repo.JITGrantGet(g.ID)
	if got.State != djit.StateRevoked {
		t.Fatalf("expected revoked after sweep, got %+v", got)
	}
}

type recordingPlanLink struct {
	plans []api.Plan
}

func (l *recordingPlanLink) Apply(_ context.Context, p api.Plan) (api.PlanStatus, error) {
	l.plans = append(l.plans, p)
	return api.PlanStatus{Key: p.Key, State: "committed"}, nil
}

func TestPlanEscalatorUsesIsolatedJITSlotWithExplicitExpiry(t *testing.T) {
	link := &recordingPlanLink{}
	esc := &PlanEscalator{
		Link:    link,
		IsLocal: func(nodeID string) bool { return nodeID == "local" },
	}
	// Zero expiresAt must be rejected.
	if err := esc.GrantSudo(context.Background(), "local", "carol", time.Time{}); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("zero expiresAt err=%v, want Invalid", err)
	}

	exp := time.Unix(1700000300, 0)
	if err := esc.GrantSudo(context.Background(), "local", "carol", exp); err != nil {
		t.Fatalf("GrantSudo: %v", err)
	}
	if err := esc.RevokeSudo(context.Background(), "local", "carol"); err != nil {
		t.Fatalf("RevokeSudo: %v", err)
	}
	if len(link.plans) != 2 {
		t.Fatalf("expected 2 plans, got %d", len(link.plans))
	}
	for i, wantPresent := range []bool{true, false} {
		if len(link.plans[i].Steps) != 1 || link.plans[i].Steps[0].Intent != api.IntentHostSudoersPut {
			t.Fatalf("plan %d unexpected steps: %+v", i, link.plans[i].Steps)
		}
		var payload api.HostSudoers
		if err := json.Unmarshal(link.plans[i].Steps[0].Payload, &payload); err != nil {
			t.Fatalf("plan %d decode payload: %v", i, err)
		}
		if payload.Slot != "jit" || payload.Present != wantPresent {
			t.Fatalf("plan %d payload=%+v, want slot=jit present=%v", i, payload, wantPresent)
		}
		if wantPresent && payload.ExpiresAt != exp.Unix() {
			t.Fatalf("plan %d expires_at=%d, want %d", i, payload.ExpiresAt, exp.Unix())
		}
	}
}

func TestJITRequestGrantValidatesTargetNode(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	esc := &fakeEscalator{}
	repo := &memJITRepo{}
	m := &Module{
		Env:           module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store:         repo,
		Escalator:     esc,
		BindingAlive:  func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:   knownNodes,
		AccountActive: allAccountsActive,
	}
	ctx := context.Background()

	for _, id := range []string{"ghost-node", "*", "n1 "} {
		if _, err := m.RequestGrant(ctx, id, "alice", "ops", "unknown node", djit.Binding{Kind: djit.BindingLogin, ID: "sess-alice"}, 120); fault.KindOf(err) != fault.NotFound {
			t.Fatalf("unknown node %q err=%v, want NotFound", id, err)
		}
	}
	if _, err := m.RequestGrant(ctx, "revoked-node", "alice", "ops", "revoked", djit.Binding{Kind: djit.BindingLogin, ID: "sess-alice"}, 120); fault.KindOf(err) != fault.Denied {
		t.Fatalf("revoked node err=%v, want Denied", err)
	}
	if len(repo.grants) != 0 || esc.granted != 0 {
		t.Fatalf("rejected requests must not persist or escalate: grants=%d escalations=%d", len(repo.grants), esc.granted)
	}

	_, err := m.opRequest(module.TypedCall[api.JITGrantRequestParams]{
		Call:   &module.Call{Ctx: ctx, Caller: module.Caller{User: "alice", Session: "sess-alice"}},
		Params: &api.JITGrantRequestParams{NodeID: "ghost-node", HostUser: "ops", TTLSeconds: 120},
	})
	if fault.KindOf(err) != fault.NotFound {
		t.Fatalf("opRequest unknown node err=%v, want NotFound", err)
	}

	for _, id := range []string{"local", "n1", "n2"} {
		g, err := m.RequestGrant(ctx, id, "alice", "ops", "ok", djit.Binding{Kind: djit.BindingLogin, ID: "sess-alice"}, 120)
		if err != nil || g.NodeID != id || g.State != djit.StateActive {
			t.Fatalf("known node %q: %+v %v", id, g, err)
		}
	}
	if len(repo.grants) != 3 || esc.granted != 3 {
		t.Fatalf("known nodes: grants=%d escalations=%d, want 3/3", len(repo.grants), esc.granted)
	}

	unwired := &Module{Env: m.Env, Store: &memJITRepo{}, Escalator: &fakeEscalator{}, AccountActive: allAccountsActive}
	if _, err := unwired.RequestGrant(ctx, "local", "alice", "ops", "unwired", djit.Binding{Kind: djit.BindingLogin, ID: "sess-alice"}, 120); fault.KindOf(err) != fault.Unsupported {
		t.Fatalf("nil RequireNode err=%v, want Unsupported", err)
	}
}

func TestJITRevokeBySessionIsSessionScoped(t *testing.T) {
	ctx := context.Background()
	repo := &memJITRepo{grants: map[string]djit.Grant{}}
	esc := &fakeEscalator{}
	m := &Module{
		Env:   module.Env{Clock: hostfake.NewClock(time.Unix(1700000000, 0)), IDs: &hostfake.IDs{}},
		Store: repo, Escalator: esc,
		RequireNode:   func(context.Context, string) error { return nil },
		Live:          &LiveSessions{},
		BindingAlive:  func(context.Context, djit.Binding) (bool, error) { return true, nil },
		AccountActive: allAccountsActive,
	}
	g1, err := m.RequestGrant(ctx, "n1", "alice", "ops", "a", djit.Binding{Kind: djit.BindingLogin, ID: "sess-1"}, 120)
	if err != nil {
		t.Fatal(err)
	}
	g2, err := m.RequestGrant(ctx, "n1", "alice", "ops", "b", djit.Binding{Kind: djit.BindingLogin, ID: "sess-2"}, 120)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.RevokeBinding(ctx, djit.BindingLogin, "sess-1"); err != nil {
		t.Fatal(err)
	}
	var got1, got2 djit.Grant
	var ok1, ok2 bool
	_ = repo.Read(ctx, func(r Repo) error {
		var e error
		got1, ok1, e = r.JITGrantGet(g1.ID)
		if e != nil {
			return e
		}
		got2, ok2, e = r.JITGrantGet(g2.ID)
		return e
	})
	if !ok1 || got1.State != djit.StateRevoked {
		t.Fatalf("sess-1 grant want revoked, got %+v", got1)
	}
	if !ok2 || got2.State != djit.StateActive {
		t.Fatalf("sess-2 grant must remain active, got %+v", got2)
	}
}

func TestJITSweepReclaimsSessionOrphansOnRestart(t *testing.T) {
	ctx := context.Background()
	repo := &memJITRepo{grants: map[string]djit.Grant{}}
	esc := &fakeEscalator{}
	m := &Module{
		Env:   module.Env{Clock: hostfake.NewClock(time.Unix(1700000000, 0)), IDs: &hostfake.IDs{}},
		Store: repo, Escalator: esc,
		RequireNode:   func(context.Context, string) error { return nil },
		Live:          &LiveSessions{},
		BindingAlive:  func(context.Context, djit.Binding) (bool, error) { return false, nil },
		AccountActive: allAccountsActive,
	}
	g := djit.Grant{
		ID: "orphan-1", NodeID: "n1", Account: "alice", HostUser: "ops",
		State: djit.StateActive, TTLSeconds: 900, GrantedAt: 1700000000,
		ExpiresAt: 1700000900, SessionID: "dead-sess",
	}
	_ = repo.Write(ctx, func(r Repo) error { return r.JITGrantPut(g) })

	n, err := m.SweepExpired(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("sweep count=%d want 1", n)
	}
	var found djit.Grant
	var ok bool
	_ = repo.Read(ctx, func(r Repo) error {
		var e error
		found, ok, e = r.JITGrantGet("orphan-1")
		return e
	})
	if !ok || (found.State != djit.StateRevoked && found.State != djit.StateExpired) {
		t.Fatalf("orphan grant not reclaimed: %+v", found)
	}
	if esc.revoked != 1 {
		t.Fatalf("host revoke calls=%d want 1", esc.revoked)
	}
}

func TestJITGrantSudoFailureEntersRevoking(t *testing.T) {
	ctx := context.Background()
	repo := &memJITRepo{grants: map[string]djit.Grant{}}
	esc := &fakeEscalator{grantErr: errors.New("host write uncertain")}
	m := &Module{
		Env:   module.Env{Clock: hostfake.NewClock(time.Unix(1700000000, 0)), IDs: &hostfake.IDs{}},
		Store: repo, Escalator: esc,
		BindingAlive:  func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:   func(context.Context, string) error { return nil },
		AccountActive: allAccountsActive,
	}
	_, err := m.RequestGrant(ctx, "n1", "alice", "ops", "x", djit.Binding{Kind: djit.BindingLogin, ID: "sess-a"}, 120)
	if err == nil {
		t.Fatal("expected grant error")
	}
	var found djit.Grant
	var ok bool
	for _, g := range repo.grants {
		found, ok = g, true
	}
	if !ok || found.State != djit.StateRevoking {
		t.Fatalf("uncertain host grant must enter revoking, got %+v", found)
	}
}

func TestJITBindingSessionRequired(t *testing.T) {
	ctx := context.Background()
	m := &Module{
		Env:   module.Env{Clock: hostfake.NewClock(time.Unix(1700000000, 0)), IDs: &hostfake.IDs{}},
		Store: &memJITRepo{grants: map[string]djit.Grant{}}, Escalator: &fakeEscalator{},
		BindingAlive:  func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:   func(context.Context, string) error { return nil },
		AccountActive: allAccountsActive,
	}
	if _, err := m.RequestGrant(ctx, "n1", "alice", "ops", "x", djit.Binding{}, 120); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("empty session must be refused, got %v", err)
	}
	ctx = module.WithTransportSession(ctx, "transport-1")
	c := module.TypedCall[api.JITGrantRequestParams]{
		Call:   &module.Call{Ctx: ctx, Caller: module.Caller{User: "alice"}},
		Params: &api.JITGrantRequestParams{NodeID: "n1", HostUser: "ops", TTLSeconds: 120},
	}
	if _, err := m.opRequest(c); err != nil {
		t.Fatalf("transport session should bind: %v", err)
	}
}

// TestJITLocalCLIOperatorBinding: local CLI binds kind operator and the account
// id, not a prefixed string. Connection close does not revoke it.
func TestJITLocalCLIOperatorBinding(t *testing.T) {
	ctx := context.Background()
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	repo := &memJITRepo{grants: map[string]djit.Grant{}}
	m := &Module{
		Env:   module.Env{Clock: clk, IDs: &hostfake.IDs{}},
		Store: repo, Escalator: &fakeEscalator{},
		BindingAlive:  func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:   func(context.Context, string) error { return nil },
		Live:          &LiveSessions{},
		BootID:        "boot-a",
		AccountActive: allAccountsActive,
	}
	tctx := module.WithTransportSession(ctx, "transport-should-not-bind")
	c := module.TypedCall[api.JITGrantRequestParams]{
		Call:   &module.Call{Ctx: tctx, Caller: module.Caller{User: "alice", Via: "cli"}},
		Params: &api.JITGrantRequestParams{NodeID: "n1", HostUser: "ops", TTLSeconds: 120, Reason: "incident"},
	}
	res, err := m.opRequest(c)
	if err != nil {
		t.Fatalf("local CLI grant: %v", err)
	}
	info := res.(api.JITGrantInfo)
	got, _, _ := repo.JITGrantGet(info.ID)
	if got.BindingKind != djit.BindingOperator || got.SessionID != "alice" || got.BindingEpoch != "boot-a" {
		t.Fatalf("local CLI binding = kind %q id %q epoch %q", got.BindingKind, got.SessionID, got.BindingEpoch)
	}
	if err := m.RevokeBinding(ctx, djit.BindingTransport, "transport-should-not-bind"); err != nil {
		t.Fatal(err)
	}
	got, _, _ = repo.JITGrantGet(info.ID)
	if got.State != djit.StateActive {
		t.Fatalf("transport End must not revoke operator grant, state=%s", got.State)
	}
	if _, err := m.SweepExpired(ctx); err != nil {
		t.Fatal(err)
	}
	got, _, _ = repo.JITGrantGet(info.ID)
	if got.State != djit.StateActive {
		t.Fatalf("same-boot operator grant must survive sweep, state=%s", got.State)
	}
	if err := m.RevokeGrant(ctx, info.ID); err != nil {
		t.Fatal(err)
	}
}

func TestJITOperatorRestartRaceDoesNotRevivePreviousBoot(t *testing.T) {
	ctx := context.Background()
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	repo := &memJITRepo{grants: map[string]djit.Grant{}}
	esc := &fakeEscalator{}
	gen := &hostfake.IDs{}
	mA := &Module{
		Env: module.Env{Clock: clk, IDs: gen}, Store: repo, Escalator: esc,
		BindingAlive: func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:  func(context.Context, string) error { return nil }, BootID: "boot-a",
		AccountActive: allAccountsActive,
	}
	c := module.TypedCall[api.JITGrantRequestParams]{
		Call:   &module.Call{Ctx: ctx, Caller: module.Caller{User: "bob", Via: "cli"}},
		Params: &api.JITGrantRequestParams{NodeID: "n1", HostUser: "ops", TTLSeconds: 900},
	}
	res, err := mA.opRequest(c)
	if err != nil {
		t.Fatal(err)
	}
	oldID := res.(api.JITGrantInfo).ID

	// New process, same operator requests again BEFORE the startup sweep.
	mB := &Module{
		Env: module.Env{Clock: clk, IDs: gen}, Store: repo, Escalator: esc,
		RequireNode: func(context.Context, string) error { return nil }, BootID: "boot-b",
		AccountActive: allAccountsActive,
	}
	res, err = mB.opRequest(c)
	if err != nil {
		t.Fatal(err)
	}
	newID := res.(api.JITGrantInfo).ID
	n, err := mB.SweepExpired(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("sweep count=%d want 1 (previous boot only)", n)
	}
	old, _, _ := repo.JITGrantGet(oldID)
	fresh, _, _ := repo.JITGrantGet(newID)
	if !old.IsTerminal() {
		t.Fatalf("previous boot operator grant survived, state=%s", old.State)
	}
	if fresh.State != djit.StateActive {
		t.Fatalf("current boot operator grant revoked, state=%s", fresh.State)
	}
}

func TestJITLocalCLITTLExpiry(t *testing.T) {
	ctx := context.Background()
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	repo := &memJITRepo{grants: map[string]djit.Grant{}}
	esc := &fakeEscalator{}
	live := &LiveSessions{}
	m := &Module{
		Env:   module.Env{Clock: clk, IDs: &hostfake.IDs{}},
		Store: repo, Escalator: esc,
		BindingAlive:  func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:   func(context.Context, string) error { return nil },
		Live:          live,
		AccountActive: allAccountsActive,
	}
	c := module.TypedCall[api.JITGrantRequestParams]{
		Call:   &module.Call{Ctx: ctx, Caller: module.Caller{User: "carol", Via: "cli"}},
		Params: &api.JITGrantRequestParams{NodeID: "n1", HostUser: "ops", TTLSeconds: 60},
	}
	res, err := m.opRequest(c)
	if err != nil {
		t.Fatal(err)
	}
	id := res.(api.JITGrantInfo).ID

	clk.Advance(61 * time.Second)
	n, err := m.SweepExpired(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("TTL sweep count=%d want 1", n)
	}
	got, _, _ := repo.JITGrantGet(id)
	if got.State != djit.StateExpired {
		t.Fatalf("TTL reclaim want expired, got %s", got.State)
	}
}

func TestJITLoginSessionEndDoesNotCrossSessions(t *testing.T) {
	ctx := context.Background()
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	repo := &memJITRepo{grants: map[string]djit.Grant{}}
	esc := &fakeEscalator{}
	m := &Module{
		Env:   module.Env{Clock: clk, IDs: &hostfake.IDs{}},
		Store: repo, Escalator: esc,
		BindingAlive:  func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:   func(context.Context, string) error { return nil },
		Live:          &LiveSessions{},
		AccountActive: allAccountsActive,
	}

	// Web/remote style: Caller.Session wins over Via and transport.
	web1 := module.TypedCall[api.JITGrantRequestParams]{
		Call:   &module.Call{Ctx: module.WithTransportSession(ctx, "ws-1"), Caller: module.Caller{User: "alice", Via: "web", Session: "login-a"}},
		Params: &api.JITGrantRequestParams{NodeID: "n1", HostUser: "ops", TTLSeconds: 120},
	}
	web2 := module.TypedCall[api.JITGrantRequestParams]{
		Call:   &module.Call{Ctx: module.WithTransportSession(ctx, "ws-2"), Caller: module.Caller{User: "alice", Via: "web", Session: "login-b"}},
		Params: &api.JITGrantRequestParams{NodeID: "n1", HostUser: "ops", TTLSeconds: 120},
	}
	r1, err := m.opRequest(web1)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := m.opRequest(web2)
	if err != nil {
		t.Fatal(err)
	}
	idA, idB := r1.(api.JITGrantInfo).ID, r2.(api.JITGrantInfo).ID
	ga, _, _ := repo.JITGrantGet(idA)
	gb, _, _ := repo.JITGrantGet(idB)
	if ga.SessionID != "login-a" || gb.SessionID != "login-b" {
		t.Fatalf("login sessions must bind, got %q / %q", ga.SessionID, gb.SessionID)
	}

	// Ending login-a must not revoke login-b; transport End must not revoke either.
	if err := m.RevokeBinding(ctx, djit.BindingLogin, "login-a"); err != nil {
		t.Fatal(err)
	}
	if err := m.RevokeBinding(ctx, djit.BindingTransport, "ws-1"); err != nil {
		t.Fatal(err)
	}
	ga, _, _ = repo.JITGrantGet(idA)
	gb, _, _ = repo.JITGrantGet(idB)
	if ga.State != djit.StateRevoked {
		t.Fatalf("login-a grant want revoked, got %s", ga.State)
	}
	if gb.State != djit.StateActive {
		t.Fatalf("login-b grant must survive login-a and ws-1 end, got %s", gb.State)
	}
}

func TestBridgeEndClosedStoreOnlyIgnoredWhileStopping(t *testing.T) {
	m := &Module{
		Env:           module.Env{Clock: hostfake.NewClock(time.Unix(1700000000, 0)), IDs: &hostfake.IDs{}},
		Store:         closedStore{},
		AccountActive: allAccountsActive,
	}
	if err := (Bridge{Module: m}).End(context.Background(), "any"); !errors.Is(err, port.ErrStoreClosed) {
		t.Fatalf("closed store outside shutdown must be returned, got %v", err)
	}
	b := Bridge{Module: m, Stopping: func() bool { return true }}
	if err := b.End(context.Background(), "any"); err != nil {
		t.Fatalf("closed store during shutdown must be ignored, got %v", err)
	}
	text := Bridge{Module: m, Stopping: func() bool { return true }}
	m.Store = textClosed{}
	if err := text.End(context.Background(), "any"); err == nil {
		t.Fatal("error text must not be treated as a closed store")
	}
}

func TestJITAPITokenBindingAndNilLookupFailsClosed(t *testing.T) {
	ctx := context.Background()
	repo := &memJITRepo{grants: map[string]djit.Grant{}}
	m := &Module{
		Env:   module.Env{Clock: hostfake.NewClock(time.Unix(1700000000, 0)), IDs: &hostfake.IDs{}},
		Store: repo, Escalator: &fakeEscalator{},
		RequireNode:   func(context.Context, string) error { return nil },
		AccountActive: allAccountsActive,
	}
	c := module.TypedCall[api.JITGrantRequestParams]{
		Call:   &module.Call{Ctx: ctx, Caller: module.Caller{User: "alice", Via: "web", TokenID: "tok-1"}},
		Params: &api.JITGrantRequestParams{NodeID: "n1", HostUser: "ops", TTLSeconds: 120},
	}
	res, err := m.opRequest(c)
	if err != nil {
		t.Fatalf("api token caller must bind: %v", err)
	}
	id := res.(api.JITGrantInfo).ID
	got, _, _ := repo.JITGrantGet(id)
	if got.BindingKind != djit.BindingToken || got.SessionID != "tok-1" {
		t.Fatalf("token binding = %q %q", got.BindingKind, got.SessionID)
	}
	if _, err := m.SweepExpired(ctx); err != nil {
		t.Fatal(err)
	}
	got, _, _ = repo.JITGrantGet(id)
	if !got.IsTerminal() {
		t.Fatalf("nil BindingAlive must fail closed, state=%s", got.State)
	}
}

func TestJITAccountDisableRevokesOperatorGrant(t *testing.T) {
	ctx := context.Background()
	repo := &memJITRepo{grants: map[string]djit.Grant{}}
	m := &Module{
		Env:   module.Env{Clock: hostfake.NewClock(time.Unix(1700000000, 0)), IDs: &hostfake.IDs{}},
		Store: repo, Escalator: &fakeEscalator{},
		BindingAlive: func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:  func(context.Context, string) error { return nil }, BootID: "boot-a",
		AccountActive: allAccountsActive,
	}
	c := module.TypedCall[api.JITGrantRequestParams]{
		Call:   &module.Call{Ctx: ctx, Caller: module.Caller{User: "dana", Via: "cli"}},
		Params: &api.JITGrantRequestParams{NodeID: "n1", HostUser: "ops", TTLSeconds: 900},
	}
	res, err := m.opRequest(c)
	if err != nil {
		t.Fatal(err)
	}
	id := res.(api.JITGrantInfo).ID
	if err := m.RevokeByAccount(ctx, "dana"); err != nil {
		t.Fatal(err)
	}
	got, _, _ := repo.JITGrantGet(id)
	if got.State != djit.StateRevoked {
		t.Fatalf("account revoke want revoked, got %s", got.State)
	}
}

type closedStore struct{}

func (closedStore) Read(context.Context, func(Repo) error) error {
	return port.ErrStoreClosed
}
func (closedStore) Write(context.Context, func(Repo) error) error {
	return port.ErrStoreClosed
}

type textClosed struct{}

func (textClosed) Read(context.Context, func(Repo) error) error {
	return errors.New("sql: database is closed")
}
func (textClosed) Write(context.Context, func(Repo) error) error {
	return errors.New("sql: database is closed")
}

func TestJITNilAccountActiveFailsClosed(t *testing.T) {
	ctx := context.Background()
	repo := &memJITRepo{grants: map[string]djit.Grant{}}
	m := &Module{
		Env:   module.Env{Clock: hostfake.NewClock(time.Unix(1700000000, 0)), IDs: &hostfake.IDs{}},
		Store: repo, Escalator: &fakeEscalator{},
		BindingAlive: func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:  func(context.Context, string) error { return nil },
	}
	g, err := m.RequestGrant(ctx, "n1", "alice", "ops", "x", djit.Binding{Kind: djit.BindingLogin, ID: "sess-a"}, 600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SweepExpired(ctx); err != nil {
		t.Fatal(err)
	}
	got, _, _ := repo.JITGrantGet(g.ID)
	if !got.IsTerminal() {
		t.Fatalf("nil AccountActive must fail closed, state=%s", got.State)
	}
}

func TestSweepExpiredPurgesTerminalInMemoryLeases(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	esc := &fakeEscalator{}
	repo := &memJITRepo{}
	m := &Module{
		Env:           module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store:         repo,
		Escalator:     esc,
		BindingAlive:  func(context.Context, djit.Binding) (bool, error) { return true, nil },
		RequireNode:   knownNodes,
		AccountActive: allAccountsActive,
	}
	ctx := context.Background()
	g1, err := m.RequestGrant(ctx, "n1", "alice", "ops", "task1", djit.Binding{Kind: djit.BindingLogin, ID: "s1"}, 60)
	if err != nil {
		t.Fatal(err)
	}
	g2, err := m.RequestGrant(ctx, "n1", "bob", "ops", "task2", djit.Binding{Kind: djit.BindingLogin, ID: "s2"}, 600)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.RevokeGrant(ctx, g2.ID); err != nil {
		t.Fatal(err)
	}
	clk.Advance(120 * time.Second)
	if n, err := m.SweepExpired(ctx); err != nil || n != 1 {
		t.Fatalf("SweepExpired = (%d, %v), want (1, nil) for %s", n, err, g1.ID)
	}
	if rem := m.leaseStore().List(clk.Now()); len(rem) != 0 {
		t.Fatalf("expected all terminal/expired leases purged from memory, got %+v", rem)
	}
}
