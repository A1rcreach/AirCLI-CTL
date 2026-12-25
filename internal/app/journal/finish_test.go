package journal

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

type failAtStateStore struct {
	base       port.Store
	failState  State
	failErr    error
	statesSeen []State
}

func (s *failAtStateStore) Read(ctx context.Context, fn func(port.Tx) error) error {
	return s.base.Read(ctx, fn)
}

func (s *failAtStateStore) Write(ctx context.Context, fn func(port.Tx) error) error {
	return s.base.Write(ctx, func(tx port.Tx) error {
		return fn(&failAtStateTx{Tx: tx, parent: s})
	})
}

type failAtStateTx struct {
	port.Tx
	parent *failAtStateStore
}

func (t *failAtStateTx) UpdateOp(op port.Operation) error {
	t.parent.statesSeen = append(t.parent.statesSeen, State(op.State))
	if State(op.State) == t.parent.failState {
		return t.parent.failErr
	}
	return t.Tx.UpdateOp(op)
}

func TestOpFinishShortCircuitsOnStepFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("Prepared fails does not call Applied or Commit", func(t *testing.T) {
		t.Parallel()
		base := teststore.Open(t, filepath.Join(t.TempDir(), "airctl.db"))
		boom := errors.New("disk full on prepared")
		st := &failAtStateStore{base: base, failState: Prepared, failErr: boom}
		j := New(st, nil, "", clock.System{}, ids.Random{Clock: clock.System{}})
		j.Recoverer("test.op", Recoverer{})
		sc := NewScope(j, func(port.Tx) struct{} { return struct{}{} })

		op, err := sc.Begin(ctx, "test.op", "sub", 0, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = op.Finish(ctx)
		if !errors.Is(err, boom) {
			t.Fatalf("expected %v, got %v", boom, err)
		}
		if len(st.statesSeen) != 1 || st.statesSeen[0] != Prepared {
			t.Fatalf("expected only Prepared attempt, saw %v", st.statesSeen)
		}
		got, err := sc.Get(ctx, op.ID())
		if err != nil {
			t.Fatal(err)
		}
		if State(got.State) != Planned {
			t.Fatalf("expected persisted state Planned, got %s", got.State)
		}
	})

	t.Run("Applied fails does not call Commit", func(t *testing.T) {
		t.Parallel()
		base := teststore.Open(t, filepath.Join(t.TempDir(), "airctl.db"))
		boom := errors.New("disk full on applied")
		st := &failAtStateStore{base: base, failState: Applied, failErr: boom}
		j := New(st, nil, "", clock.System{}, ids.Random{Clock: clock.System{}})
		j.Recoverer("test.op", Recoverer{})
		sc := NewScope(j, func(port.Tx) struct{} { return struct{}{} })

		op, err := sc.Begin(ctx, "test.op", "sub", 0, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := op.Prepared(ctx); err != nil {
			t.Fatal(err)
		}
		err = op.Finish(ctx)
		if !errors.Is(err, boom) {
			t.Fatalf("expected %v, got %v", boom, err)
		}
		if len(st.statesSeen) != 2 || st.statesSeen[0] != Prepared || st.statesSeen[1] != Applied {
			t.Fatalf("expected [Prepared, Applied], saw %v", st.statesSeen)
		}
		got, err := sc.Get(ctx, op.ID())
		if err != nil {
			t.Fatal(err)
		}
		if State(got.State) != Prepared {
			t.Fatalf("expected persisted state Prepared, got %s", got.State)
		}
	})

	t.Run("happy path from Planned commits", func(t *testing.T) {
		t.Parallel()
		base := teststore.Open(t, filepath.Join(t.TempDir(), "airctl.db"))
		j := New(base, nil, "", clock.System{}, ids.Random{Clock: clock.System{}})
		j.Recoverer("test.op", Recoverer{})
		sc := NewScope(j, func(port.Tx) struct{} { return struct{}{} })

		op, err := sc.Begin(ctx, "test.op", "sub", 0, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := op.Finish(ctx); err != nil {
			t.Fatalf("Finish: %v", err)
		}
		got, err := sc.Get(ctx, op.ID())
		if err != nil {
			t.Fatal(err)
		}
		if State(got.State) != Committed {
			t.Fatalf("expected Committed, got %s", got.State)
		}
	})
}
