package journal

import (
	"context"
	"errors"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// A plan sent twice under one key starts one operation: the second Begin
// records nothing and returns the first operation, whatever its state;
// ByKey finds it; another key starts its own.
func TestIdempotencyKey(t *testing.T) {
	j, s, _, _ := setup(t)
	ctx := context.Background()
	const key = "ctl:20261212T0800-aa"
	op, prior, err := s.BeginKeyed(ctx, key, "a", "web", 0, map[string]int{"revision": 3}, nil)
	if err != nil || prior != nil || op == nil {
		t.Fatalf("first begin: %v %v %v", op, prior, err)
	}
	checked := false
	again, prior, err := s.BeginKeyed(ctx, key, "a", "web", 0, nil, func(port.AccountRepo) error { checked = true; return nil })
	if err != nil || again != nil || prior == nil || prior.ID != op.ID() || prior.State != Planned {
		t.Fatalf("second begin: %v %+v %v", again, prior, err)
	}
	if checked {
		t.Error("the check of a repeated plan ran")
	}
	if err := op.Applied(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(ctx, op, func(port.AccountRepo) error { return nil }); err != nil {
		t.Fatal(err)
	}
	got, err := j.ByKey(ctx, key)
	if err != nil || got.ID != op.ID() || got.State != Committed || got.Key != key {
		t.Fatalf("ByKey after commit: %+v %v", got, err)
	}
	if _, prior, _ := s.BeginKeyed(ctx, key, "a", "web", 0, nil, nil); prior == nil || prior.State != Committed {
		t.Fatalf("a committed plan's key ran again: %+v", prior)
	}
	if _, err := j.ByKey(ctx, "ctl:never-sent-1"); !errors.Is(err, fault.NotFound) {
		t.Fatalf("unknown key: %v", err)
	}
	other, prior, err := s.BeginKeyed(ctx, "ctl:20261212T0800-bb", "a", "web", 0, nil, nil)
	if err != nil || prior != nil || other == nil || other.ID() == op.ID() {
		t.Fatalf("another key: %v %+v %v", other, prior, err)
	}
	// operations the daemon starts itself carry no key and never collide
	for range 2 {
		if _, err := s.Begin(ctx, "a", "loop", 0, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
}
