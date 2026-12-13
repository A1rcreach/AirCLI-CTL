package audit

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

type view struct{ s port.Store }

func (v view) Read(ctx context.Context, fn func(Repo) error) error {
	return v.s.Read(ctx, func(tx port.Tx) error { return fn(tx) })
}
func (v view) Write(ctx context.Context, fn func(Repo) error) error {
	return v.s.Write(ctx, func(tx port.Tx) error { return fn(tx) })
}

// Intents a crash left open are settled at start from the plan journal: a
// committed plan is ok with its op id, a rolled-back plan and any other
// request AIR-INTERRUPTED; a settled log has no open intent.
func TestSettleOpenIntents(t *testing.T) {
	s := teststore.New(t)
	m := &Module{Store: view{s}, Sink: &hostfake.ExecSink{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	plan := func(key string) string {
		return `{"op":"plan.apply","params":{"request_id":"r","idempotency_key":"` + key + `","subject":"x","steps":null}}`
	}
	if err := s.Write(ctx, func(tx port.Tx) error {
		for _, op := range []port.Operation{{ID: "op-c", Key: "k-c", Type: "plan.apply", State: "committed", Plan: "{}", Undo: "[]"},
			{ID: "op-r", Key: "k-r", Type: "plan.apply", State: "rolled_back", Plan: "{}", Undo: "[]"}} {
			if err := tx.InsertOp(op); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Record(ctx,
		audit.Entry{Phase: audit.Intent, Op: string(api.OpPlanApply), RequestID: "req-c", Body: plan("k-c")},
		audit.Entry{Phase: audit.Intent, Op: string(api.OpPlanApply), RequestID: "req-r", Body: plan("k-r")},
		audit.Entry{Phase: audit.Intent, Op: string(api.OpPlanApply), RequestID: "req-n", Body: plan("k-none")},
		audit.Entry{Phase: audit.Intent, Op: "state.units", RequestID: "req-s"},
		audit.Entry{Phase: audit.Intent, Op: "state.units", RequestID: "req-done"},
		audit.Entry{Phase: audit.Result, Op: "state.units", RequestID: "req-done", Outcome: "ok"}); err != nil {
		t.Fatal(err)
	}
	n, err := m.Settle(ctx)
	if err != nil || n != 4 {
		t.Fatalf("settled %d, %v", n, err)
	}
	want := map[string]string{"req-c": "ok/op-c", "req-r": "AIR-INTERRUPTED/op-r", "req-n": "AIR-INTERRUPTED/", "req-s": "AIR-INTERRUPTED/"}
	var es []audit.Entry
	_ = s.Read(ctx, func(tx port.Tx) error { var err error; es, err = tx.AllAudit(); return err })
	for _, e := range es[6:] {
		got := e.Code + "/" + e.OpID
		if e.Outcome == "ok" {
			got = "ok/" + e.OpID
		}
		if e.Phase != audit.Result || want[e.RequestID] != got {
			t.Errorf("%s settled as %s (%s), want %s", e.RequestID, got, e.Phase, want[e.RequestID])
		}
	}
	if n, _ := m.Settle(ctx); n != 0 {
		t.Fatalf("settled again: %d", n)
	}
}

// Every record reaches journald from the persisted position; a journald
// failure keeps the position, and the next sync sends the rest.
func TestSyncToJournaldAtLeastOnce(t *testing.T) {
	s := teststore.New(t)
	j := &hostfake.ExecSink{}
	m := &Module{Store: view{s}, Sink: j, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := m.Record(ctx, audit.Entry{Phase: audit.Intent, Op: "state.units", RequestID: "r"}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := m.Sync(ctx); err != nil || n != 3 || j.Seq != 3 {
		t.Fatalf("sync %d %v (journald at %d)", n, err, j.Seq)
	}
	j.Fail = true
	_, _ = m.Record(ctx, audit.Entry{Phase: audit.Intent, Op: "state.units", RequestID: "r2"})
	if _, err := m.Sync(ctx); err == nil {
		t.Fatal("journald failure not reported")
	}
	j.Fail = false
	if n, err := m.Sync(ctx); err != nil || n != 1 || j.Seq != 4 {
		t.Fatalf("resumed sync %d %v (journald at %d)", n, err, j.Seq)
	}
}
