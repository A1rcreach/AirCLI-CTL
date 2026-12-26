package monitor

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/monitor"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/ctlstore"
)

type monUOW struct{ store port.Store }

func (u monUOW) Read(ctx context.Context, fn func(Repo) error) error {
	return u.store.Read(ctx, func(tx port.Tx) error { return fn(tx) })
}

func (u monUOW) Write(ctx context.Context, fn func(Repo) error) error {
	return u.store.Write(ctx, func(tx port.Tx) error { return fn(tx) })
}

type failMonWriteUOW struct {
	base port.UnitOfWork[Repo]
	err  error
}

func (u failMonWriteUOW) Read(ctx context.Context, fn func(Repo) error) error {
	return u.base.Read(ctx, fn)
}
func (u failMonWriteUOW) Write(ctx context.Context, fn func(Repo) error) error { return u.err }

type ctlOutboxStoreAdapter struct{ store port.Store }

func (s ctlOutboxStoreAdapter) ClaimDueOutbox(ctx context.Context, now int64, leaseToken string, leaseUntil int64, limit int) ([]outbox.Record, error) {
	var out []outbox.Record
	err := s.store.Write(ctx, func(tx port.Tx) error {
		var err error
		out, err = tx.ClaimDueOutbox(now, leaseToken, leaseUntil, limit)
		return err
	})
	return out, err
}

func (s ctlOutboxStoreAdapter) MarkOutboxSent(ctx context.Context, id, leaseToken string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error { return tx.MarkOutboxSent(id, leaseToken, now) })
}

func (s ctlOutboxStoreAdapter) MarkOutboxRetry(ctx context.Context, id, leaseToken string, attempts int, nextAttemptAt int64, lastErr string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error {
		return tx.MarkOutboxRetry(id, leaseToken, attempts, nextAttemptAt, lastErr, now)
	})
}

func (s ctlOutboxStoreAdapter) MarkOutboxDead(ctx context.Context, id, leaseToken string, attempts int, lastErr string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error {
		return tx.MarkOutboxDead(id, leaseToken, attempts, lastErr, now)
	})
}

func (s ctlOutboxStoreAdapter) ResetLeasedOutbox(ctx context.Context, now int64) (int64, error) {
	var n int64
	err := s.store.Write(ctx, func(tx port.Tx) error {
		var err error
		n, err = tx.ResetLeasedOutbox(now)
		return err
	})
	return n, err
}

type flakyNotifier struct {
	mu       sync.Mutex
	failLeft int
	emitted  []dn.AlertSignal
}

func (n *flakyNotifier) Emit(_ context.Context, sig dn.AlertSignal) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.failLeft > 0 {
		n.failLeft--
		return errors.New("transient notify failure")
	}
	n.emitted = append(n.emitted, sig)
	return nil
}

func (n *flakyNotifier) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.emitted)
}

type manualClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *manualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *manualClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func TestMonitorAlertsTransactionalOutboxRetryAndRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := ctlstore.New(t, "k1")
	clk := &manualClock{t: time.Unix(1_700_000_000, 0)}
	idGen := ids.Random{Clock: clock.System{}}

	notifier := &flakyNotifier{failLeft: 1}
	relay := outbox.NewRelay(outbox.Config{
		Store:   ctlOutboxStoreAdapter{store: st},
		Now:     clk.Now,
		NewID:   idGen.New,
		Backoff: resilience.BackoffConfig{Base: 5 * time.Second, Max: 30 * time.Second},
	})
	m := New(&Module{
		Env:      module.Env{Clock: clk, IDs: idGen},
		Store:    monUOW{store: st},
		Outbox:   relay,
		Notifier: notifier,
	})
	m.RegisterOutbox(relay)

	nowMs := clk.Now().UnixMilli()
	if err := st.Write(ctx, func(tx port.Tx) error {
		return tx.PutPoints([]port.MetricPoint{
			{ServiceID: "svc-1", Metric: string(dm.MetricCPU), At: nowMs - 20_000, Value: 95},
			{ServiceID: "svc-1", Metric: string(dm.MetricCPU), At: nowMs - 10_000, Value: 96},
			{ServiceID: "svc-1", Metric: string(dm.MetricCPU), At: nowMs, Value: 97},
		})
	}); err != nil {
		t.Fatal(err)
	}

	target := dm.Target{
		ServiceID: "svc-1",
		Name:      "api",
		Collect:   dm.Collect{Enabled: true, Interval: 10},
		Alerts:    []dm.Alert{{Metric: dm.MetricCPU, Op: dm.Above, Threshold: 80, For: 10}},
	}

	// 1. Evaluate commits firing alert + outbox atomically.
	m.evaluate(ctx, []dm.Target{target}, nowMs)

	// First delivery fails transiently; outbox schedules retry (never silently dropped).
	if _, err := relay.ProcessOnce(ctx); err != nil {
		t.Fatalf("ProcessOnce 1: %v", err)
	}
	if notifier.count() != 0 {
		t.Fatalf("expected 0 delivered after first transient failure, got %d", notifier.count())
	}

	// 2. Simulate restart: fresh Module + fresh Relay over the same DB.
	clk.Advance(10 * time.Second)
	relay2 := outbox.NewRelay(outbox.Config{
		Store: ctlOutboxStoreAdapter{store: st},
		Now:   clk.Now,
		NewID: idGen.New,
	})
	m2 := New(&Module{
		Env:      module.Env{Clock: clk, IDs: idGen},
		Store:    monUOW{store: st},
		Outbox:   relay2,
		Notifier: notifier,
	})
	m2.RegisterOutbox(relay2)

	// Durable alerts endpoint sees the firing alert even on fresh Module.
	alertsResAny, err := m2.alerts(module.TypedCall[api.Empty]{Call: &module.Call{Ctx: ctx}})
	if err != nil {
		t.Fatalf("alerts: %v", err)
	}
	alertsRes := alertsResAny.(api.MonitorAlertsResult)
	if len(alertsRes.Alerts) != 1 || alertsRes.Alerts[0].Service != "api" {
		t.Fatalf("expected durable firing alert after restart, got %+v", alertsRes.Alerts)
	}

	// Retry succeeds after backoff!
	if _, err := relay2.ProcessOnce(ctx); err != nil {
		t.Fatalf("ProcessOnce 2: %v", err)
	}
	if notifier.count() != 1 {
		t.Fatalf("expected firing alert delivered on retry, got %d", notifier.count())
	}

	// 3. DB write failure must NOT update m.firing or enqueue outbox.
	mFail := New(&Module{
		Env:      module.Env{Clock: clk, IDs: idGen},
		Store:    failMonWriteUOW{base: monUOW{store: st}, err: errors.New("db locked")},
		Outbox:   relay2,
		Notifier: notifier,
	})
	mFail.evaluate(ctx, []dm.Target{target}, nowMs)
	mFail.mu.Lock()
	inMemCount := len(mFail.firing)
	mFail.mu.Unlock()
	if inMemCount != 0 {
		t.Fatalf("failed DB write must not mutate in-memory m.firing, got %d", inMemCount)
	}
}
