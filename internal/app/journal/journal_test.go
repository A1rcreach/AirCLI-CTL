package journal

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/store"
)

type recEffects struct{ steps []Step }

func (r *recEffects) Undo(_ context.Context, s Step) error { r.steps = append(r.steps, s); return nil }

type noFiles struct{ ports.Files }

func (noFiles) EnsureDir(string, uint32, int, int) error { return nil }

func setup(t *testing.T) (*Journal, *recEffects, *store.DB) {
	db, err := store.Open(filepath.Join(t.TempDir(), "j.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	fx := &recEffects{}
	j := &Journal{Store: db, Effects: fx, Files: noFiles{}, BackupRoot: "/x", Now: time.Now,
		Recoverers: map[string]Recoverer{"a": {}, "b": {Verify: func(context.Context, ports.Operation) (bool, func(ports.Tx) error, error) {
			return true, func(tx ports.Tx) error { return tx.AddGroup("committed-by-recovery", 1) }, nil
		}}}}
	return j, fx, db
}

func TestAbortReplaysUndoInReverse(t *testing.T) {
	j, fx, _ := setup(t)
	ctx := context.Background()
	op, err := j.Begin(ctx, "a", "s", 1, map[string]string{"x": "y"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	op.Undo(ctx, Step{Kind: UnitStop, Unit: "u1"})
	op.Undo(ctx, Step{Kind: RemoveFile, Path: "/f"})
	op.Abort(ctx, nil)
	if len(fx.steps) != 2 || fx.steps[0].Kind != RemoveFile || fx.steps[1].Kind != UnitStop {
		t.Fatalf("undo order %+v", fx.steps)
	}
	if op.Record().State != RolledBack {
		t.Fatal(op.Record().State)
	}
}

func TestRecoverRollsBackOrCommits(t *testing.T) {
	j, fx, db := setup(t)
	ctx := context.Background()
	a, _ := j.Begin(ctx, "a", "s1", 1, nil, nil)
	a.Undo(ctx, Step{Kind: UnitStop, Unit: "u"})
	a.Applied(ctx)
	b, _ := j.Begin(ctx, "b", "s2", 1, nil, nil)
	b.Applied(ctx)
	c, _ := j.Begin(ctx, "b", "s3", 1, nil, nil) // planned: never verified, rolled back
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
	db.Read(ctx, func(tx ports.Tx) error {
		ok, _ := tx.HasGroup("committed-by-recovery")
		left, _ := tx.UnfinishedOps()
		if !ok || len(left) != 0 {
			t.Errorf("commit fn not applied or ops left: %v %d", ok, len(left))
		}
		return nil
	})
	if _, err := j.Begin(ctx, "unknown", "x", 1, nil, nil); err == nil {
		t.Fatal("op type without recoverer accepted")
	}
}
