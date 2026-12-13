package event

import (
	"context"
	"log/slog"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

type repo struct{ s port.Store }

func (r repo) Read(ctx context.Context, fn func(port.EventRepo) error) error {
	return r.s.Read(ctx, func(tx port.Tx) error { return fn(tx) })
}

func (r repo) Write(ctx context.Context, fn func(port.EventRepo) error) error {
	return r.s.Write(ctx, func(tx port.Tx) error { return fn(tx) })
}

func TestPublishPersistsWakesAndFiltersSubscribers(t *testing.T) {
	ctx := context.Background()
	b := NewBus(repo{teststore.New(t)}, &hostfake.Clock{}, slog.Default())
	var got []Kind
	b.Subscribe(func(k Kind) bool { return k.Source() != "reconcile" }, func(_ context.Context, e Event) { got = append(got, e.Kind) })
	w := b.Changed()
	b.Publish(ctx, "service.started", "web", "active/running")
	select {
	case <-w:
	default:
		t.Fatal("followers not woken")
	}
	b.Publish(ctx, "reconcile.drift", "web", "")
	if len(got) != 1 || got[0] != "service.started" {
		t.Fatalf("subscriber saw %v", got)
	}
	es, err := b.Since(ctx, 0, 10)
	if err != nil || len(es) != 2 || es[1].Kind != "reconcile.drift" {
		t.Fatalf("recorded %v %v", es, err)
	}
	if Kind("unit.state_changed").Source() != "unit" || Kind("bare").Source() != "bare" {
		t.Error("Source")
	}
}
