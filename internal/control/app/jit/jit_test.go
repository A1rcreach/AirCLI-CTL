package jit

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	djit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/jit"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

type memJITRepo struct {
	mu     sync.Mutex
	grants map[string]djit.Grant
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

type fakeEscalator struct {
	granted int
	revoked int
}

func (e *fakeEscalator) GrantSudo(context.Context, string, string, int) error {
	e.granted++
	return nil
}
func (e *fakeEscalator) RevokeSudo(context.Context, string, string) error {
	e.revoked++
	return nil
}

func TestJITGrantAndExpirySweep(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1700000000, 0)}
	esc := &fakeEscalator{}
	repo := &memJITRepo{}
	m := &Module{
		Env:       module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store:     repo,
		Escalator: esc,
	}

	ctx := context.Background()
	g, err := m.RequestGrant(ctx, "n1", "alice", "ops", "emergency debug", 120)
	if err != nil || g.State != djit.StateActive || esc.granted != 1 {
		t.Fatalf("RequestGrant: %+v %v", g, err)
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
