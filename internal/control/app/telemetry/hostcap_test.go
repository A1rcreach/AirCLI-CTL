package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func TestHubProbeHostCapabilities(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1_700_000_000, 0))

	// 1. Unwired -> not_installed
	h := NewHub(16)
	h.Clock = clk
	probes, err := h.ProbeHostCapabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if probes[hostcap.TelemetrySentinel].State != hostcap.StateNotInstalled {
		t.Fatalf("unwired state=%q want not_installed", probes[hostcap.TelemetrySentinel].State)
	}

	// 2. Wired, no sample yet -> stopped
	h.RunLocal = func(ctx context.Context, _ time.Duration, _ func([]byte) error) error {
		<-ctx.Done()
		return ctx.Err()
	}
	probes, _ = h.ProbeHostCapabilities(context.Background())
	if probes[hostcap.TelemetrySentinel].State != hostcap.StateStopped {
		t.Fatalf("wired cold-start state=%q want stopped", probes[hostcap.TelemetrySentinel].State)
	}

	// 3. Fresh sample ingested -> ready
	raw, _ := json.Marshal(api.NodeTelemetryFast{CPUPercent: f64p(12.5)})
	h.IngestEnvelope(api.HostMetricsEnvelope{NodeID: LocalNodeID, Kind: "fast", TS: clk.Now().Unix(), Data: raw})
	probes, _ = h.ProbeHostCapabilities(context.Background())
	if probes[hostcap.TelemetrySentinel].State != hostcap.StateReady {
		t.Fatalf("fresh sample state=%q want ready", probes[hostcap.TelemetrySentinel].State)
	}

	// 4. Sample becomes stale (> offlineAfterSec) -> unreachable
	clk.Advance(time.Duration(offlineAfterSec+1) * time.Second)
	probes, _ = h.ProbeHostCapabilities(context.Background())
	if probes[hostcap.TelemetrySentinel].State != hostcap.StateUnreachable {
		t.Fatalf("stale sample state=%q want unreachable", probes[hostcap.TelemetrySentinel].State)
	}

	// 5. Local stream exits with non-context error before any sample -> unreachable,
	//    then recovers to ready once a fresh sample arrives.
	var logBuf bytes.Buffer
	hErr := NewHub(16)
	hErr.Clock = clk
	hErr.Log = slog.New(slog.NewTextHandler(&logBuf, nil))
	hErr.RunLocal = func(context.Context, time.Duration, func([]byte) error) error {
		return errors.New("daemon stream disconnected")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		hErr.Run(ctx)
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		p, _ := hErr.ProbeHostCapabilities(context.Background())
		if p[hostcap.TelemetrySentinel].State == hostcap.StateUnreachable {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	probes, _ = hErr.ProbeHostCapabilities(context.Background())
	if probes[hostcap.TelemetrySentinel].State != hostcap.StateUnreachable {
		t.Fatalf("stream error state=%q want unreachable", probes[hostcap.TelemetrySentinel].State)
	}
	if !strings.Contains(logBuf.String(), "local telemetry stream exited") {
		t.Fatalf("expected stream error warning log, got %q", logBuf.String())
	}
	hErr.IngestEnvelope(api.HostMetricsEnvelope{NodeID: LocalNodeID, Kind: "fast", TS: clk.Now().Unix(), Data: raw})
	probes, _ = hErr.ProbeHostCapabilities(context.Background())
	if probes[hostcap.TelemetrySentinel].State != hostcap.StateReady {
		t.Fatalf("recovered sample state=%q want ready", probes[hostcap.TelemetrySentinel].State)
	}
}

func TestRekeyPreservesReady10mBuckets(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1_700_000_400, 0))
	st := newMemStore()
	h := NewHub(16)
	h.Clock = clk
	h.Store = st

	// Seed both source ("local") and destination ("node-hub-1") so rekey merges into existing dstNS.
	h.mu.Lock()
	src := h.getOrCreateLocked(LocalNodeID)
	src.enqueue10mBucket(1_700_000_400)
	src.enqueue10mBucket(1_700_001_000)
	dst := h.getOrCreateLocked("node-hub-1")
	dst.enqueue10mBucket(1_700_000_400) // duplicate should not double-enqueue
	h.mu.Unlock()

	h.ReconcileLocal(context.Background(), LocalNodeID, "node-hub-1")

	h.mu.RLock()
	defer h.mu.RUnlock()
	if _, exists := h.nodes[LocalNodeID]; exists {
		t.Fatal("source node must be deleted after rekey")
	}
	got := h.nodes["node-hub-1"].ready10mBuckets
	if len(got) != 2 || got[0] != 1_700_000_400 || got[1] != 1_700_001_000 {
		t.Fatalf("ready10mBuckets=%v want [1700000400 1700001000]", got)
	}
}

type backlogPruneStore struct {
	*memTelemetryStore
	prune1mCalls int
	prune1mRem   int64
}

func (s *backlogPruneStore) Write(_ context.Context, fn func(port.TelemetryRepo) error) error {
	return fn(s)
}

func (s *backlogPruneStore) PruneRollup1m(beforeTS int64, limit int) (int64, error) {
	s.prune1mCalls++
	s.pruned1mTS = beforeTS
	if s.prune1mRem >= int64(limit) {
		s.prune1mRem -= int64(limit)
		return int64(limit), nil
	}
	n := s.prune1mRem
	s.prune1mRem = 0
	return n, nil
}

func TestPruneDrainsBacklogAcrossSteps(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1_700_000_000, 0))
	st := &backlogPruneStore{
		memTelemetryStore: newMemStore(),
		prune1mRem:        int64(pruneBatchLimit) + 1200, // needs 2 batches to drain
	}
	h := NewHub(16)
	h.Clock = clk
	h.Store = st

	// Step 1: hits pruneBatchLimit -> must leave lastPruneAt=0 to drain immediately on next Step.
	h.Step(context.Background())
	if st.prune1mCalls != 1 {
		t.Fatalf("step 1 prune1mCalls=%d want 1", st.prune1mCalls)
	}

	// Step 2 (only 5s later, well within pruneEverySec): drains remaining 1200 rows.
	clk.Advance(5 * time.Second)
	h.Step(context.Background())
	if st.prune1mCalls != 2 || st.prune1mRem != 0 {
		t.Fatalf("step 2 prune1mCalls=%d rem=%d want 2, 0", st.prune1mCalls, st.prune1mRem)
	}

	// Step 3 (5s later, backlog empty): must NOT prune again until pruneEverySec elapses.
	clk.Advance(5 * time.Second)
	h.Step(context.Background())
	if st.prune1mCalls != 2 {
		t.Fatalf("step 3 prune1mCalls=%d want 2 (hourly throttle restored)", st.prune1mCalls)
	}
}

func TestPendingRollupQueuesBoundedOnStoreFailure(t *testing.T) {
	var logBuf bytes.Buffer
	clk := hostfake.NewClock(time.Unix(1_700_000_000, 0))
	st := newMemStore()
	st.failWrite = errors.New("sqlite busy")
	h := NewHub(16)
	h.Clock = clk
	h.Store = st
	h.Log = slog.New(slog.NewTextHandler(&logBuf, nil))

	h.mu.Lock()
	ns := h.getOrCreateLocked("n1")
	for i := 0; i < maxPendingRollups+50; i++ {
		ns.enqueueRollup(port.TelemetryRollupRow{NodeID: "n1", BucketTS: int64(i * 60)})
	}
	for i := 0; i < maxPending10mBuckets+30; i++ {
		ns.enqueue10mBucket(int64(i * 600))
	}
	h.mu.Unlock()

	h.Step(context.Background())

	h.mu.RLock()
	got1m := len(h.nodes["n1"].readyRollups)
	got10m := len(h.nodes["n1"].ready10mBuckets)
	first1m := h.nodes["n1"].readyRollups[0].BucketTS
	first10m := h.nodes["n1"].ready10mBuckets[0]
	h.mu.RUnlock()

	if got1m != maxPendingRollups {
		t.Fatalf("readyRollups len=%d want %d", got1m, maxPendingRollups)
	}
	if first1m != 50*60 {
		t.Fatalf("oldest 1m rollup=%d want %d (oldest dropped)", first1m, 50*60)
	}
	if got10m != maxPending10mBuckets {
		t.Fatalf("ready10mBuckets len=%d want %d", got10m, maxPending10mBuckets)
	}
	if first10m != 30*600 {
		t.Fatalf("oldest 10m bucket=%d want %d (oldest dropped)", first10m, 30*600)
	}
	if !strings.Contains(logBuf.String(), "telemetry persist failed") {
		t.Fatalf("expected persist failure warning log, got %q", logBuf.String())
	}
}
