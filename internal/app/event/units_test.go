package event

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

// observer hands out one channel per Watch; the test closes them as a
// lost bus connection would.
type observer struct {
	spi.UnitObserver
	mu  sync.Mutex
	chs []chan spi.UnitEvent
	got chan int
}

func (o *observer) Watch(ctx context.Context, units []string) (<-chan spi.UnitEvent, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	ch := make(chan spi.UnitEvent, 4)
	o.chs = append(o.chs, ch)
	o.got <- len(o.chs)
	return ch, nil
}

func (o *observer) ch(i int) chan spi.UnitEvent {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.chs[i]
}

// Regression: a subscription closed by the bus (not by a change of the
// unit set) is made again at once, and its signals become events again.
func TestWatchUnitsSubscribesAgainAfterTheBusWentAway(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := NewBus(repo{teststore.New(t)}, &hostfake.Clock{}, slog.New(slog.DiscardHandler))
	o := &observer{got: make(chan int, 8)}
	go b.WatchUnits(ctx, o, func(context.Context) ([]string, error) { return []string{"gw.service"}, nil }, UnitKinds{State: "unit.state_changed", Job: "unit.job_finished", Files: "unit.files_changed"})
	wait := func(want int) {
		t.Helper()
		select {
		case n := <-o.got:
			if n != want {
				t.Fatalf("subscription %d, want %d", n, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no subscription %d (the lost bus was not subscribed again)", want)
		}
	}
	wait(1)
	close(o.ch(0)) // the bus connection went away
	wait(2)
	o.ch(1) <- spi.UnitEvent{Kind: spi.UnitChanged, Unit: "gw.service", ActiveState: "active", SubState: "running"}
	deadline := time.Now().Add(5 * time.Second)
	for {
		es, err := b.Since(ctx, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(es) == 1 && es[0].Kind == "unit.state_changed" && es[0].Subject == "gw.service" && es[0].Data == "active/running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("events after resubscribing: %+v", es)
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case n := <-o.got:
		t.Fatalf("subscription %d without a lost bus or a changed unit set", n)
	case <-time.After(100 * time.Millisecond):
	}
}
