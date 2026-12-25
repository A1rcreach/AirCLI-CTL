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
func (r *memJITRepo) JITGrantExpired(now int64) ([]djit.Grant, error) {
	var out []djit.Grant
	for _, g := range r.grants {
		if g.IsExpired(now) {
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
		Env:         module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store:       repo,
		Escalator:   esc,
		RequireNode: knownNodes,
	}

	ctx := context.Background()
	g, err := m.RequestGrant(ctx, "n1", "alice", "ops", "emergency debug", 120)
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
		Env:         module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store:       repo,
		Escalator:   esc,
		RequireNode: knownNodes,
	}
	ctx := context.Background()

	if _, err := m.RequestGrant(ctx, "", "alice", "ops", "missing node", 120); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("empty node_id err=%v, want Invalid", err)
	}
	if _, err := m.RequestGrant(ctx, "n1", "alice", "ops", "bad ttl", -1); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("negative ttl err=%v, want Invalid", err)
	}

	g1, err := m.RequestGrant(ctx, "n1", "alice", "ops", "debug", 120)
	if err != nil {
		t.Fatal(err)
	}
	g2, err := m.RequestGrant(ctx, "n1", "bob", "ops", "debug2", 120)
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

	// RevokeBySession revokes bob's last active grant on ("n1", "ops") and calls RevokeSudo once.
	if err := m.RevokeBySession(ctx, "n1", "bob", "sess-1"); err != nil {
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
		Env:         module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store:       repo,
		Escalator:   esc,
		RequireNode: knownNodes,
	}

	ctx := context.Background()
	_, err := m.RequestGrant(ctx, "n1", "alice", "ops", "incident", 120)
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
		Env:         module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store:       repo,
		Escalator:   esc,
		RequireNode: knownNodes,
	}
	ctx := context.Background()
	g, err := m.RequestGrant(ctx, "n1", "alice", "ops", "debug", 120)
	if err != nil {
		t.Fatal(err)
	}

	revokeErr := errors.New("disconnect host error")
	esc.revokeErr = revokeErr
	err = m.RevokeBySession(ctx, "", "alice", "sess-42")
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
		Env:         module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store:       repo,
		Escalator:   esc,
		RequireNode: knownNodes,
	}
	ctx := context.Background()

	for _, id := range []string{"ghost-node", "*", "n1 "} {
		if _, err := m.RequestGrant(ctx, id, "alice", "ops", "unknown node", 120); fault.KindOf(err) != fault.NotFound {
			t.Fatalf("unknown node %q err=%v, want NotFound", id, err)
		}
	}
	if _, err := m.RequestGrant(ctx, "revoked-node", "alice", "ops", "revoked", 120); fault.KindOf(err) != fault.Denied {
		t.Fatalf("revoked node err=%v, want Denied", err)
	}
	if len(repo.grants) != 0 || esc.granted != 0 {
		t.Fatalf("rejected requests must not persist or escalate: grants=%d escalations=%d", len(repo.grants), esc.granted)
	}

	_, err := m.opRequest(module.TypedCall[api.JITGrantRequestParams]{
		Call:   &module.Call{Ctx: ctx, Caller: module.Caller{User: "alice"}},
		Params: &api.JITGrantRequestParams{NodeID: "ghost-node", HostUser: "ops", TTLSeconds: 120},
	})
	if fault.KindOf(err) != fault.NotFound {
		t.Fatalf("opRequest unknown node err=%v, want NotFound", err)
	}

	for _, id := range []string{"local", "n1", "n2"} {
		g, err := m.RequestGrant(ctx, id, "alice", "ops", "ok", 120)
		if err != nil || g.NodeID != id || g.State != djit.StateActive {
			t.Fatalf("known node %q: %+v %v", id, g, err)
		}
	}
	if len(repo.grants) != 3 || esc.granted != 3 {
		t.Fatalf("known nodes: grants=%d escalations=%d, want 3/3", len(repo.grants), esc.granted)
	}

	unwired := &Module{Env: m.Env, Store: &memJITRepo{}, Escalator: &fakeEscalator{}}
	if _, err := unwired.RequestGrant(ctx, "local", "alice", "ops", "unwired", 120); fault.KindOf(err) != fault.Unsupported {
		t.Fatalf("nil RequireNode err=%v, want Unsupported", err)
	}
}
