package telemetry

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

type memTelemetryStore struct {
	mu      sync.Mutex
	rollups []port.Telemetry1mRow
	traffic map[string]port.TrafficMonthlyRow
}

func newMemTelemetryStore() *memTelemetryStore {
	return &memTelemetryStore{traffic: map[string]port.TrafficMonthlyRow{}}
}

func (s *memTelemetryStore) Read(_ context.Context, fn func(port.TelemetryRepo) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn(s)
}

func (s *memTelemetryStore) Write(_ context.Context, fn func(port.TelemetryRepo) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn(s)
}

func (s *memTelemetryStore) UpsertTelemetry1m(r port.Telemetry1mRow) error {
	s.rollups = append(s.rollups, r)
	return nil
}

func (s *memTelemetryStore) ListTelemetry1m(nodeID string, since int64) ([]port.Telemetry1mRow, error) {
	var out []port.Telemetry1mRow
	for _, r := range s.rollups {
		if r.NodeID == nodeID && r.BucketTS >= since {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *memTelemetryStore) RecordTrafficSample(nodeID, month string, rxTotal, txTotal uint64, now int64) error {
	key := nodeID + "|" + month
	cur, ok := s.traffic[key]
	if !ok {
		s.traffic[key] = port.TrafficMonthlyRow{
			NodeID: nodeID, Month: month, LastRx: rxTotal, LastTx: txTotal, UpdatedAt: now,
		}
		return nil
	}
	if rxTotal >= cur.LastRx {
		cur.RxBytes += rxTotal - cur.LastRx
	} else {
		cur.RxBytes += rxTotal
	}
	if txTotal >= cur.LastTx {
		cur.TxBytes += txTotal - cur.LastTx
	} else {
		cur.TxBytes += txTotal
	}
	cur.LastRx = rxTotal
	cur.LastTx = txTotal
	cur.UpdatedAt = now
	s.traffic[key] = cur
	return nil
}

func (s *memTelemetryStore) ListTrafficMonthly(month string) ([]port.TrafficMonthlyRow, error) {
	var out []port.TrafficMonthlyRow
	for _, r := range s.traffic {
		if r.Month == month {
			out = append(out, r)
		}
	}
	return out, nil
}

func TestTelemetryHubRingAndSubscribe(t *testing.T) {
	h := NewHub(3)
	ch, unsub := h.Subscribe()
	defer unsub()

	for i := 1; i <= 5; i++ {
		raw, _ := json.Marshal(Sample{TimestampUnix: int64(i * 2), CPUPercent: float64(i * 10)})
		h.Ingest(context.Background(), "n1", raw)
	}
	latest, ok := h.Latest("n1")
	if !ok || latest.CPUPercent != 50 {
		t.Fatalf("latest=%+v ok=%v", latest, ok)
	}
	series := h.Series("n1")
	if len(series) != 3 || series[0].CPUPercent != 30 || series[2].CPUPercent != 50 {
		t.Fatalf("series=%+v", series)
	}
	all := h.AllLatest()
	if len(all) != 1 || all["n1"].CPUPercent != 50 {
		t.Fatalf("all=%+v", all)
	}
	select {
	case s := <-ch:
		if s.NodeID != "n1" {
			t.Fatalf("sub=%+v", s)
		}
	default:
		t.Fatal("expected live subscriber sample")
	}
}

func TestLocalLaneStandaloneAndModeTransitions(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	h := NewHub(8)
	h.Clock = fixedClock{t: now}

	var alerts []string
	h.Alert = func(_ context.Context, nodeID, topic, _, _ string, _ map[string]any) {
		alerts = append(alerts, topic+":"+nodeID)
	}

	target := LocalTarget{NodeID: LocalNodeID, Active: true}
	h.LocalIdentity = func(context.Context) (LocalTarget, error) { return target, nil }
	sampleCalls := 0
	h.LocalSample = func(context.Context) ([]byte, error) {
		sampleCalls++
		return json.Marshal(Sample{
			TimestampUnix:    now.Unix(),
			CPUPercent:       float64(10 * sampleCalls),
			MemUsedBytes:     4 << 30,
			MemTotalBytes:    8 << 30,
			DiskUsedBytes:    20 << 30,
			DiskTotalBytes:   100 << 30,
			NetRxBytesPerSec: 1200,
			NetTxBytesPerSec: 800,
			NetRxTotalBytes:  uint64(1000 * sampleCalls),
			NetTxTotalBytes:  uint64(500 * sampleCalls),
			UptimeSec:        3600,
		})
	}

	// 1. Standalone mode: samples flow under "local" and surface via ops.
	if !h.SampleLocalOnce(ctx) {
		t.Fatal("expected standalone sample to succeed")
	}
	latestRes, err := h.opLatest(&module.Call{Ctx: ctx})
	if err != nil {
		t.Fatal(err)
	}
	latest := latestRes.([]api.NodeTelemetrySample)
	if len(latest) != 1 || latest[0].NodeID != LocalNodeID || latest[0].CPUPercent != 10 {
		t.Fatalf("standalone opLatest=%+v", latest)
	}
	seriesRes, err := h.opSeries(&module.Call{Ctx: ctx, Params: &api.NodeTelemetrySeriesParams{NodeID: LocalNodeID}})
	if err != nil {
		t.Fatal(err)
	}
	if s := seriesRes.([]api.NodeTelemetrySample); len(s) != 1 || s[0].NodeID != LocalNodeID {
		t.Fatalf("standalone opSeries=%+v", s)
	}

	// 2. Switch to HubOn: "local" is evicted, new samples use hub node_id, no false offline alert.
	target = LocalTarget{NodeID: "hub-node-1", Active: true}
	if !h.SampleLocalOnce(ctx) {
		t.Fatal("expected hub local sample to succeed")
	}
	all := h.AllLatest()
	if len(all) != 1 {
		t.Fatalf("expected only hub-node-1 after transition, got %+v", all)
	}
	if _, ok := all[LocalNodeID]; ok {
		t.Fatal("stale local identity must be evicted on HubOn")
	}
	if all["hub-node-1"].CPUPercent != 20 {
		t.Fatalf("hub-node-1 sample=%+v", all["hub-node-1"])
	}
	// Advance clock past offlineAfterSec: evicted "local" must NOT trigger offline alert.
	h.Clock = fixedClock{t: now.Add(30 * time.Second)}
	h.Ingest(ctx, "hub-node-1", []byte(`{"ts":1700000030,"cpu_percent":25}`))
	h.Step(ctx)
	if len(alerts) != 0 {
		t.Fatalf("unexpected alerts after local eviction: %+v", alerts)
	}

	// 3. Switch to remote spoke (inactive): evicts hub-node-1 and pauses local sampling.
	beforeCalls := sampleCalls
	target = LocalTarget{NodeID: "", Active: false}
	if h.SampleLocalOnce(ctx) {
		t.Fatal("expected sampling to pause when local target is inactive")
	}
	if sampleCalls != beforeCalls {
		t.Fatalf("LocalSample must not be called when inactive (%d -> %d)", beforeCalls, sampleCalls)
	}
	if len(h.AllLatest()) != 0 {
		t.Fatalf("expected empty telemetry after pausing local lane, got %+v", h.AllLatest())
	}

	// 4. Switch back to standalone: resumes under "local".
	target = LocalTarget{NodeID: LocalNodeID, Active: true}
	if !h.SampleLocalOnce(ctx) {
		t.Fatal("expected standalone sample to resume")
	}
	if s, ok := h.Latest(LocalNodeID); !ok || s.NodeID != LocalNodeID {
		t.Fatalf("expected resumed local sample, got %+v ok=%v", s, ok)
	}
}

func TestLocalLaneStandaloneRollupAndTraffic(t *testing.T) {
	ctx := context.Background()
	store := newMemTelemetryStore()
	h := NewHub(8)
	h.Store = store
	t0 := time.Unix(1_700_000_040, 0).UTC()
	h.Clock = fixedClock{t: t0}
	rx := uint64(10_000)
	tx := uint64(5_000)
	h.LocalSample = func(context.Context) ([]byte, error) {
		return json.Marshal(Sample{
			TimestampUnix:   h.nowTime().Unix(),
			CPUPercent:      35,
			MemUsedBytes:    2 << 30,
			MemTotalBytes:   8 << 30,
			DiskUsedBytes:   10 << 30,
			NetRxTotalBytes: rx,
			NetTxTotalBytes: tx,
		})
	}

	if !h.SampleLocalOnce(ctx) {
		t.Fatal("expected first standalone sample")
	}
	h.Step(ctx)

	// Next minute with additional traffic delta.
	t1 := t0.Add(60 * time.Second)
	h.Clock = fixedClock{t: t1}
	rx = 12_500
	tx = 6_200
	if !h.SampleLocalOnce(ctx) {
		t.Fatal("expected second standalone sample")
	}
	h.Step(ctx)

	seriesRes, err := h.opSeries(&module.Call{
		Ctx:    ctx,
		Params: &api.NodeTelemetrySeriesParams{NodeID: LocalNodeID, Since: (t0.Unix() / 60) * 60},
	})
	if err != nil {
		t.Fatal(err)
	}
	if s := seriesRes.([]api.NodeTelemetrySample); len(s) != 2 {
		t.Fatalf("want 2 persisted 1m rollups for local, got %+v", s)
	}

	trafficRes, err := h.opTraffic(&module.Call{
		Ctx:    ctx,
		Params: &api.NodeTelemetryTrafficParams{Month: t1.Format("2006-01")},
	})
	if err != nil {
		t.Fatal(err)
	}
	tr := trafficRes.([]api.NodeTrafficMonthly)
	if len(tr) != 1 || tr[0].NodeID != LocalNodeID || tr[0].RxBytes != 2500 || tr[0].TxBytes != 1200 {
		t.Fatalf("want local monthly traffic 2500/1200, got %+v", tr)
	}
}

func TestLocalLaneRunSamplesImmediately(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	h := NewHub(4)
	h.SampleInterval = 10 * time.Millisecond
	ch, unsub := h.Subscribe()
	defer unsub()

	h.LocalSample = func(context.Context) ([]byte, error) {
		return json.Marshal(Sample{TimestampUnix: 1_700_000_000, CPUPercent: 42})
	}

	done := make(chan struct{})
	go func() {
		h.Run(ctx)
		close(done)
	}()

	select {
	case s := <-ch:
		if s.NodeID != LocalNodeID || s.CPUPercent != 42 {
			t.Fatalf("unexpected sample=%+v", s)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for immediate local telemetry sample")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not exit on context cancel")
	}
}
