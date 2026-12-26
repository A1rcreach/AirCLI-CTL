package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/leak"
)

type blockingSender struct {
	kind    dn.ChannelKind
	started chan struct{}
	release chan struct{}
	sent    atomic.Int64
}

func (s *blockingSender) Kind() dn.ChannelKind { return s.kind }

func (s *blockingSender) Send(ctx context.Context, _ dn.Channel, _ []byte, _ dn.DeliveryMessage) (port.SendResult, error) {
	select {
	case s.started <- struct{}{}:
	default:
	}
	select {
	case <-s.release:
		s.sent.Add(1)
		return port.SendResult{StatusCode: 200}, nil
	case <-ctx.Done():
		return port.SendResult{}, ctx.Err()
	}
}

// TestConcurrencyNotifySlowConsumerBackpressureAndStop verifies that burst Emit
// traffic against a slow/blocking delivery sender applies bounded backpressure
// and converges cleanly with zero leaked goroutines when Run(ctx) is cancelled.
func TestConcurrencyNotifySlowConsumerBackpressureAndStop(t *testing.T) {
	leak.Check(t)
	store := newMemStore()
	clk := hostfake.NewClock(time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC))
	sealer := &hostfake.Sealer{}

	sender := &blockingSender{
		kind:    dn.ChannelWebhook,
		started: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	m := &Module{
		Env:     module.Env{Clock: clk, IDs: &fakeIDs{}},
		Store:   store,
		Sealer:  sealer,
		Senders: map[dn.ChannelKind]port.ChannelSender{dn.ChannelWebhook: sender},
	}

	if _, err := m.channelCreate(module.TypedCall[api.NotifyChannelCreateParams]{
		Call: &module.Call{Ctx: context.Background()},
		Params: &api.NotifyChannelCreateParams{
			Name:   "slow-hook",
			Kind:   "webhook",
			Config: json.RawMessage(`{"url":"https://hooks.example.com/slow"}`),
			Secret: json.RawMessage(`{"signing_secret":"secret"}`),
		},
	}); err != nil {
		t.Fatalf("channelCreate: %v", err)
	}

	runCtx, cancelRun := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		m.Run(runCtx)
	}()

	var wg sync.WaitGroup
	for w := range concWriters {
		wg.Add(1)
		go func(writer int) {
			defer wg.Done()
			for i := range concEvents {
				_ = m.Emit(context.Background(), dn.AlertSignal{
					EventKey:  fmt.Sprintf("ev-%d-%d", writer, i),
					DedupeKey: fmt.Sprintf("dd-%d-%d", writer, i),
					Topic:     "service.down",
					Severity:  dn.Error,
					Title:     dn.Text{Key: "alert.slow"},
					Body:      dn.Text{Key: "alert.body"},
					Origin:    dn.OriginLocal,
				})
			}
		}(w)
	}
	wg.Wait()

	close(sender.release)
	cancelRun()
	<-runDone
}

// TestConcurrencyNotifyMetricsAndEmitInterleaved verifies concurrent Emit,
// NotifyMetrics, Prune, and HandleSpokeReport calls remain race-free and leak-free.
func TestConcurrencyNotifyMetricsAndEmitInterleaved(t *testing.T) {
	leak.Check(t)
	store := newMemStore()
	clk := hostfake.NewClock(time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC))
	m := &Module{
		Env:    module.Env{Clock: clk, IDs: &fakeIDs{}},
		Store:  store,
		Sealer: &hostfake.Sealer{},
	}

	var wg sync.WaitGroup
	for w := range concWriters {
		wg.Add(1)
		go func(writer int) {
			defer wg.Done()
			for i := range concEvents {
				_ = m.Emit(context.Background(), dn.AlertSignal{
					EventKey:  fmt.Sprintf("k-%d-%d", writer, i),
					DedupeKey: fmt.Sprintf("d-%d-%d", writer, i),
					Topic:     "backup.failed",
					Severity:  dn.Warn,
					Title:     dn.Text{Key: "alert.conc"},
					Origin:    dn.OriginLocal,
				})
				_ = m.NotifyMetrics(context.Background())
				if i%4 == 0 {
					_ = m.Prune(context.Background())
				}
			}
		}(w)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range concEvents {
			_, _ = m.HandleSpokeReport(context.Background(), api.NodeNotifyReportParams{
				NodeID: fmt.Sprintf("spoke-%d", i%concWriters),
			})
		}
	}()
	wg.Wait()
}
