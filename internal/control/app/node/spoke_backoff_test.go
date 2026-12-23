package node_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/nodekit"
)

type spyForwardSource struct {
	calls atomic.Int64
}

func (s *spyForwardSource) FlushToHub(_ context.Context, _ nodemod.SessionPeer) error {
	s.calls.Add(1)
	return nil
}

// TestSpokeLoopJitteredBackoff verifies spoke.go uses resilience.BackoffConfig
// with 25% jitter (no hand-rolled doubling left).
func TestSpokeLoopJitteredBackoff(t *testing.T) {
	t.Parallel()
	clk := fixedClock{t: time.Unix(1_700_000_000, 0)}
	store := nodekit.NewStore()
	mod := &nodemod.Module{
		Env:   module.Env{IDs: ids.Random{Clock: clk}, Clock: clk},
		Store: store,
	}
	// Enroll spoke config so sessionOnce attempts Dial (which fails deterministically).
	if err := store.Write(context.Background(), func(r nodemod.Repo) error {
		h, _ := r.HubGet()
		h.Mode = "off"
		h.NodeID = "spoke-1"
		h.HubEndpoint = "127.0.0.1:9443"
		h.CACertPEM = "ca"
		h.NodeCertPEM = "cert"
		h.NodeKeyPEM = "key"
		return r.HubPut(h)
	}); err != nil {
		t.Fatal(err)
	}

	samples := []float64{0.0, 1.0, 0.5, 1.0} // factors: 0.75, 1.25, 1.00, 1.25
	idx := 0
	var sleeps []time.Duration
	ctx, cancel := context.WithCancel(context.Background())

	loop := &nodemod.SpokeLoop{
		Module:   mod,
		MinSleep: 100 * time.Millisecond,
		MaxSleep: 500 * time.Millisecond,
		Dial: func(context.Context, string, string, string, string) (nodemod.SessionPeer, error) {
			return nil, errors.New("dial failed")
		},
		JitterSample: func() float64 {
			v := samples[idx%len(samples)]
			idx++
			return v
		},
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			if len(sleeps) >= 4 {
				cancel()
				return context.Canceled
			}
			return nil
		},
	}

	_ = loop.Run(ctx)
	want := []time.Duration{
		75 * time.Millisecond,  // attempt 0: 100ms * 0.75
		250 * time.Millisecond, // attempt 1: 200ms * 1.25
		400 * time.Millisecond, // attempt 2: 400ms * 1.00
		500 * time.Millisecond, // attempt 3: clamped to MaxSleep 500ms
	}
	if len(sleeps) != len(want) {
		t.Fatalf("got %d sleeps (%v), want %d (%v)", len(sleeps), sleeps, len(want), want)
	}
	for i := range want {
		if sleeps[i] != want[i] {
			t.Errorf("sleep[%d] = %v, want %v", i, sleeps[i], want[i])
		}
	}
}

// TestSpokeLoopLocalHubDoesNotForward verifies SpokeLoop with localHub=true
// (Hub local node) MUST NOT flush notifications over node.session.notify.report.
func TestSpokeLoopLocalHubDoesNotForward(t *testing.T) {
	t.Parallel()
	clk := fixedClock{t: time.Unix(1_700_000_000, 0)}
	store := nodekit.NewStore()
	spy := &spyForwardSource{}
	mod := &nodemod.Module{
		Env:                 module.Env{IDs: ids.Random{Clock: clk}, Clock: clk},
		Store:               store,
		NotifyForwardSource: spy,
	}
	call := nodekit.Caller(t, mod)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{Listen: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	// Hub local node must report IsSpokeMode == false.
	if mod.IsSpokeMode(context.Background()) {
		t.Fatal("Hub local node must NOT report IsSpokeMode() == true")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	loop := &nodemod.SpokeLoop{
		Module:   mod,
		MinSleep: 20 * time.Millisecond,
		MaxSleep: 50 * time.Millisecond,
	}
	_ = loop.Run(ctx)

	if spy.calls.Load() != 0 {
		t.Fatalf("Hub local node called NotifyForwardSource.FlushToHub %d times; want 0", spy.calls.Load())
	}
}
