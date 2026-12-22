package journal

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

type recEffects struct{ steps []string }

type noFiles struct{ spi.Files }

func (noFiles) EnsureDir(string, uint32, int, int) error { return nil }
func (noFiles) RemoveTree(string) error                  { return nil }

func setup(t *testing.T) (*Journal, Scope[port.OpRepo], *recEffects, port.Store) {
	db := teststore.New(t)
	fx := &recEffects{}
	j := New(db, noFiles{}, "/x", &hostfake.Clock{}, &hostfake.IDs{})
	for _, k := range []string{"t.one", "t.two"} {
		Compensate(j, k, func(_ context.Context, p string) error { fx.steps = append(fx.steps, k+":"+p); return nil })
	}
	j.Recoverer("a", Recoverer{})
	s := NewScope(j, func(tx port.Tx) port.OpRepo { return tx })
	j.Recoverer("b", Recoverer{Verify: func(context.Context, port.Operation) (bool, Change, error) {
		return true, s.Change(func(r port.OpRepo) error {
			return r.InsertOp(port.Operation{ID: "committed-by-recovery", Type: "marker", State: Committed, Plan: "{}", Undo: "[]"})
		}), nil
	}})
	return j, s, fx, db
}

func TestAbortReplaysUndoInReverse(t *testing.T) {
	_, s, fx, _ := setup(t)
	ctx := context.Background()
	op, err := s.Begin(ctx, "a", "s", 1, map[string]string{"x": "y"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	op.Undo(ctx, NewStep("t.one", "u1"))
	op.Undo(ctx, NewStep("t.two", "/f"))
	op.Abort(ctx, nil)
	if len(fx.steps) != 2 || fx.steps[0] != "t.two:/f" || fx.steps[1] != "t.one:u1" {
		t.Fatalf("undo order %+v", fx.steps)
	}
	if op.Record().State != RolledBack {
		t.Fatal(op.Record().State)
	}
}

func TestRecoverRollsBackOrCommits(t *testing.T) {
	j, s, fx, db := setup(t)
	ctx := context.Background()
	a, _ := s.Begin(ctx, "a", "s1", 1, nil, nil)
	a.Undo(ctx, NewStep("t.one", "u"))
	a.Applied(ctx)
	b, _ := s.Begin(ctx, "b", "s2", 1, nil, nil)
	b.Applied(ctx)
	c, _ := s.Begin(ctx, "b", "s3", 1, nil, nil) // planned: never verified, rolled back
	_ = c
	rep, err := j.Recover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.RolledBack) != 2 || len(rep.Committed) != 1 || len(rep.Failed) != 0 {
		t.Fatalf("report %+v", rep)
	}
	if len(fx.steps) != 1 {
		t.Fatalf("undo %+v", fx.steps)
	}
	db.Read(ctx, func(tx port.Tx) error {
		_, gerr := tx.GetOp("committed-by-recovery")
		ok := gerr == nil
		left, _ := tx.UnfinishedOps()
		if !ok || len(left) != 0 {
			t.Errorf("commit fn not applied or ops left: %v %d", ok, len(left))
		}
		return nil
	})
	if _, err := s.Begin(ctx, "unknown", "x", 1, nil, nil); err == nil {
		t.Fatal("op type without recoverer accepted")
	}
}

func TestIllegalTransitionsAndUnknownCompensator(t *testing.T) {
	j, s, _, _ := setup(t)
	ctx := context.Background()
	op, _ := s.Begin(ctx, "a", "s", 1, nil, nil)
	if err := op.Applied(ctx); err != nil {
		t.Fatal(err)
	}
	if err := op.Prepared(ctx); err == nil {
		t.Fatal("applied → prepared accepted")
	}
	if err := op.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := op.Commit(ctx); err == nil {
		t.Fatal("committed → committed accepted")
	}
	op2, _ := s.Begin(ctx, "a", "s", 1, nil, nil)
	op2.Undo(ctx, NewStep("t.unregistered", 1))
	if err := op2.Abort(ctx, nil); err == nil {
		t.Fatal("step without compensator replayed silently")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate compensator accepted")
		}
	}()
	Compensate(j, FileRemove, func(context.Context, string) error { return nil })
}

func TestRecoverRollbackFailedAndSettleUndo(t *testing.T) {
	j, s, fx, db := setup(t)
	ctx := context.Background()

	// 1) A RollbackFailed op must NOT invoke Verify (which would illegally try to Commit),
	//    must replay its undo steps, and must preserve its original error cause on retry.
	verifyCalled := false
	failComp := true
	Compensate(j, "t.flaky", func(_ context.Context, p string) error {
		fx.steps = append(fx.steps, "t.flaky:"+p)
		if failComp {
			return errors.New("disk busy")
		}
		return nil
	})
	j.Recoverer("rf", Recoverer{Verify: func(context.Context, port.Operation) (bool, Change, error) {
		verifyCalled = true
		return true, Change{}, nil
	}})
	op, err := s.Begin(ctx, "rf", "svc", 1, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = op.Undo(ctx, NewStep("t.flaky", "u1"))
	_ = op.Applied(ctx)
	_ = op.Abort(ctx, errors.New("original failure"))
	if op.Record().State != RollbackFailed {
		t.Fatalf("expected rollback_failed, got %s", op.Record().State)
	}

	// Retry recovery while compensator still fails: Verify must not be called, original cause preserved.
	rep, err := j.Recover(ctx)
	if err != nil || len(rep.Failed) != 1 || verifyCalled {
		t.Fatalf("first recover: rep=%+v err=%v verifyCalled=%v", rep, err, verifyCalled)
	}
	_ = db.Read(ctx, func(tx port.Tx) error {
		got, err := tx.GetOp(op.ID())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(got.Error, "original failure") {
			t.Fatalf("original error overwritten: %q", got.Error)
		}
		return nil
	})

	// Compensator succeeds on next recovery -> transitions to rolled_back.
	failComp = false
	rep, err = j.Recover(ctx)
	if err != nil || len(rep.RolledBack) != 1 || len(rep.Failed) != 0 || verifyCalled {
		t.Fatalf("second recover: rep=%+v err=%v verifyCalled=%v", rep, err, verifyCalled)
	}

	// 2) A Settle-type op must unmarshal and replay its Undo steps.
	settled := false
	j.Recoverer("stl", Recoverer{Settle: func(context.Context, port.Operation) error { settled = true; return nil }})
	op2, err := s.Begin(ctx, "stl", "svc2", 1, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = op2.Undo(ctx, NewStep("t.one", "settle-undo"))
	_ = op2.Applied(ctx)
	fx.steps = nil
	rep, err = j.Recover(ctx)
	if err != nil || !settled || len(rep.RolledBack) != 1 {
		t.Fatalf("settle recover: rep=%+v err=%v settled=%v", rep, err, settled)
	}
	if len(fx.steps) != 1 || fx.steps[0] != "t.one:settle-undo" {
		t.Fatalf("settle undo not replayed: %+v", fx.steps)
	}
}
