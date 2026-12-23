package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

type memTelemetryStore struct {
	mu          sync.Mutex
	failWrite   error
	rollups1m   []port.TelemetryRollupRow
	rollups10m  []port.TelemetryRollupRow
	traffic     map[string]port.TrafficMonthlyRow
	pruned1mTS  int64
	pruned10mTS int64
}

func newMemStore() *memTelemetryStore {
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
	if s.failWrite != nil {
		return s.failWrite
	}
	return fn(s)
}

func (s *memTelemetryStore) UpsertRollup1m(r port.TelemetryRollupRow) error {
	for i, x := range s.rollups1m {
		if x.NodeID == r.NodeID && x.BucketTS == r.BucketTS {
			s.rollups1m[i] = r
			return nil
		}
	}
	s.rollups1m = append(s.rollups1m, r)
	return nil
}

func (s *memTelemetryStore) ListRollup1m(nodeID string, since, until int64) ([]port.TelemetryRollupRow, error) {
	var out []port.TelemetryRollupRow
	for _, r := range s.rollups1m {
		if r.NodeID == nodeID && r.BucketTS >= since && (until == 0 || r.BucketTS <= until) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *memTelemetryStore) UpsertRollup10m(r port.TelemetryRollupRow) error {
	for i, x := range s.rollups10m {
		if x.NodeID == r.NodeID && x.BucketTS == r.BucketTS {
			s.rollups10m[i] = r
			return nil
		}
	}
	s.rollups10m = append(s.rollups10m, r)
	return nil
}

func (s *memTelemetryStore) ListRollup10m(nodeID string, since, until int64) ([]port.TelemetryRollupRow, error) {
	var out []port.TelemetryRollupRow
	for _, r := range s.rollups10m {
		if r.NodeID == nodeID && r.BucketTS >= since && (until == 0 || r.BucketTS <= until) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *memTelemetryStore) Aggregate1mTo10m(nodeID string, bucket10m int64) (port.TelemetryRollupRow, bool, error) {
	var count int
	var cpuSum, cpuMax float64
	var cpuWeight int
	var hasCPU bool
	for _, r := range s.rollups1m {
		if r.NodeID != nodeID || r.BucketTS < bucket10m || r.BucketTS >= bucket10m+600 {
			continue
		}
		count += r.SampleCount
		if r.CPUAvg != nil {
			cpuSum += *r.CPUAvg * float64(r.SampleCount)
			cpuWeight += r.SampleCount
			hasCPU = true
		}
		if r.CPUMax != nil && (!hasCPU || *r.CPUMax > cpuMax) {
			cpuMax = *r.CPUMax
		}
	}
	if count == 0 {
		return port.TelemetryRollupRow{}, false, nil
	}
	row := port.TelemetryRollupRow{NodeID: nodeID, BucketTS: bucket10m, SampleCount: count}
	if cpuWeight > 0 {
		v := cpuSum / float64(cpuWeight)
		row.CPUAvg = &v
		row.CPUMax = &cpuMax
	}
	return row, true, nil
}

func (s *memTelemetryStore) PruneRollup1m(beforeTS int64, _ int) (int64, error) {
	s.pruned1mTS = beforeTS
	return 0, nil
}

func (s *memTelemetryStore) PruneRollup10m(beforeTS int64, _ int) (int64, error) {
	s.pruned10mTS = beforeTS
	return 0, nil
}

func (s *memTelemetryStore) RecordTrafficSample(nodeID, month string, rxTotal, txTotal uint64, now int64) error {
	k := nodeID + ":" + month
	cur, ok := s.traffic[k]
	if !ok {
		s.traffic[k] = port.TrafficMonthlyRow{NodeID: nodeID, Month: month, LastRx: rxTotal, LastTx: txTotal, UpdatedAt: now}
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
	cur.LastRx, cur.LastTx, cur.UpdatedAt = rxTotal, txTotal, now
	s.traffic[k] = cur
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

func (s *memTelemetryStore) RekeyTelemetryNode(fromID, toID string) error {
	for i := range s.rollups1m {
		if s.rollups1m[i].NodeID == fromID {
			s.rollups1m[i].NodeID = toID
		}
	}
	for i := range s.rollups10m {
		if s.rollups10m[i].NodeID == fromID {
			s.rollups10m[i].NodeID = toID
		}
	}
	return nil
}

func f64p(v float64) *float64 { return &v }
func u64p(v uint64) *uint64   { return &v }

func makeFastEnv(nodeID string, ts int64, cpu float64, memUsed, memTotal, rxTot, txTot uint64) api.HostMetricsEnvelope {
	raw, _ := json.Marshal(api.NodeTelemetryFast{
		CPUPercent:      f64p(cpu),
		MemUsedBytes:    u64p(memUsed),
		MemTotalBytes:   u64p(memTotal),
		NetRxTotalBytes: u64p(rxTot),
		NetTxTotalBytes: u64p(txTot),
	})
	return api.HostMetricsEnvelope{NodeID: nodeID, Kind: "fast", TS: ts, Data: raw}
}

func TestTrueMinuteAccumulatorAvgMaxAndDualTierRouting(t *testing.T) {
	base := time.Unix(1700000400, 0) // aligned to 600s (10m)
	clk := &fakeClock{t: base}
	store := newMemStore()
	h := NewHub(10)
	h.Clock = clk
	h.Store = store
	ctx := context.Background()

	// Ingest 3 fast samples in minute bucket 1700000400: cpu = 10, 40, 70 -> true avg = 40, max = 70
	h.IngestEnvelope(makeFastEnv("n1", base.Unix()+1, 10, 1000, 4000, 100, 200))
	h.IngestEnvelope(makeFastEnv("n1", base.Unix()+10, 40, 2000, 4000, 300, 400))
	h.IngestEnvelope(makeFastEnv("n1", base.Unix()+20, 70, 3000, 4000, 600, 800))

	// Advance clock past minute boundary and Step()
	clk.Set(base.Add(65 * time.Second))
	h.Step(ctx)

	if len(store.rollups1m) != 1 {
		t.Fatalf("expected 1 flushed 1m rollup, got %d", len(store.rollups1m))
	}
	r := store.rollups1m[0]
	if r.SampleCount != 3 || r.CPUAvg == nil || math.Abs(*r.CPUAvg-40.0) > 1e-6 || r.CPUMax == nil || *r.CPUMax != 70.0 {
		t.Fatalf("expected true avg=40 max=70 count=3, got %+v", r)
	}
	// Missing slow metrics stay nil (never 0)
	if r.PSICPUAvg != nil || r.DiskIOUtilAvg != nil {
		t.Fatalf("expected nil uncollected slow metrics, got psi=%v io=%v", r.PSICPUAvg, r.DiskIOUtilAvg)
	}

	// Verify 10m rollup triggers when crossing 10m boundary
	clk.Set(base.Add(605 * time.Second))
	h.Step(ctx)
	if len(store.rollups10m) != 1 || store.rollups10m[0].SampleCount != 3 {
		t.Fatalf("expected 10m rollup from 1m bucket, got %+v", store.rollups10m)
	}

	// Verify opSeries window routing: <=15m -> raw, <=48h -> 1m, >48h -> 10m
	resRaw, err := h.opSeries(module.TypedCall[api.NodeTelemetrySeriesParams]{Call: &module.Call{Ctx: ctx}, Params: &api.NodeTelemetrySeriesParams{NodeID: "n1", Since: clk.Now().Unix() - 700}})
	if err != nil {
		t.Fatal(err)
	}
	if sr := resRaw.(api.NodeTelemetrySeriesResult); sr.Resolution != "raw" || len(sr.Points) != 3 {
		t.Fatalf("expected raw 3 points, got %+v", sr)
	}

	res1m, err := h.opSeries(module.TypedCall[api.NodeTelemetrySeriesParams]{Call: &module.Call{Ctx: ctx}, Params: &api.NodeTelemetrySeriesParams{NodeID: "n1", Since: clk.Now().Unix() - 3600}})
	if err != nil {
		t.Fatal(err)
	}
	if sr := res1m.(api.NodeTelemetrySeriesResult); sr.Resolution != "1m" || len(sr.Points) != 1 {
		t.Fatalf("expected 1m 1 point, got %+v", sr)
	}

	res10m, err := h.opSeries(module.TypedCall[api.NodeTelemetrySeriesParams]{Call: &module.Call{Ctx: ctx}, Params: &api.NodeTelemetrySeriesParams{NodeID: "n1", Since: clk.Now().Unix() - 72*3600}})
	if err != nil {
		t.Fatal(err)
	}
	if sr := res10m.(api.NodeTelemetrySeriesResult); sr.Resolution != "10m" || len(sr.Points) != 1 {
		t.Fatalf("expected 10m 1 point, got %+v", sr)
	}
}

func TestLocalRekeyPreservesAllStateAndRetryOnWriteError(t *testing.T) {
	base := time.Unix(1700001000, 0)
	clk := &fakeClock{t: base}
	store := newMemStore()
	h := NewHub(10)
	h.Clock = clk
	h.Store = store
	ctx := context.Background()

	h.IngestEnvelope(makeFastEnv(LocalNodeID, base.Unix(), 25, 100, 400, 10, 20))
	capRaw, _ := json.Marshal(api.NodeTelemetryCapabilities{
		Systemd: &api.NodeTelemetrySystemdCap{
			NodeTelemetryCapabilityState: api.NodeTelemetryCapabilityState{Status: "ready", ObservedAt: base.Unix()},
		},
	})
	h.IngestEnvelope(api.HostMetricsEnvelope{NodeID: LocalNodeID, Kind: "cap", TS: base.Unix(), Data: capRaw})
	h.IngestEnvelope(makeFastEnv("hub-uuid", base.Unix()-5, 10, 50, 400, 1, 2))
	h.ReconcileLocal(ctx, LocalNodeID, "hub-uuid")

	if _, ok := h.Latest(LocalNodeID); ok {
		t.Fatal("expected old local key evicted after ReconcileLocal")
	}
	snap, ok := h.Latest("hub-uuid")
	if !ok || snap.NodeID != "hub-uuid" || snap.Capabilities == nil || snap.Capabilities.Systemd == nil {
		t.Fatalf("expected rekeyed snapshot with preserved caps under hub-uuid, got %+v ok=%v", snap, ok)
	}

	// Simulate transient write failure: rollups and dirty traffic must be retained and retried.
	store.failWrite = errors.New("sqlite busy")
	clk.Set(base.Add(65 * time.Second))
	h.Step(ctx)
	if len(store.rollups1m) != 0 {
		t.Fatalf("expected 0 persisted rollups during DB failure, got %d", len(store.rollups1m))
	}
	store.failWrite = nil
	h.Step(ctx)
	if len(store.rollups1m) != 1 {
		t.Fatalf("expected retained rollup to flush on retry, got %d", len(store.rollups1m))
	}
}

func TestOfflineAndThresholdAlerts(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1700002000, 0)}
	h := NewHub(10)
	h.Clock = clk
	h.AlertPolicy.ForSec = 0
	var topics []string
	h.Alert = func(_ context.Context, ev AlertEvent) {
		topic := ev.Topic
		topics = append(topics, topic)
	}

	h.IngestEnvelope(makeFastEnv("n1", 1700002000, 97.5, 100, 400, 0, 0))
	h.Step(context.Background())
	if len(topics) != 1 || topics[0] != "node.threshold" {
		t.Fatalf("expected node.threshold alert, got %v", topics)
	}

	clk.Set(time.Unix(1700002030, 0))
	h.Step(context.Background())
	if len(topics) != 2 || topics[1] != "node.offline" {
		t.Fatalf("expected node.offline alert, got %v", topics)
	}
}

func TestRollup10mRetriesAfterStoreFailure(t *testing.T) {
	// 1700001000 is aligned to a 10m boundary (2833335 * 600).
	base := time.Unix(1700001000, 0)
	clk := &fakeClock{t: base}
	store := newMemStore()
	h := NewHub(10)
	h.Clock = clk
	h.Store = store
	ctx := context.Background()

	// Seed node state inside bucket [base, base+600) and flush its 1m rollup.
	h.IngestEnvelope(makeFastEnv("n1", base.Unix()+10, 40, 100, 400, 10, 20))
	h.IngestEnvelope(makeFastEnv("n1", base.Unix()+20, 60, 100, 400, 20, 40))
	clk.Set(base.Add(65 * time.Second))
	h.Step(ctx)
	if len(store.rollups1m) != 1 || len(store.rollups10m) != 0 {
		t.Fatalf("expected 1m=1 10m=0 before 10m boundary, got 1m=%d 10m=%d", len(store.rollups1m), len(store.rollups10m))
	}

	// Cross 10m boundary while DB write fails: 10m bucket must be queued, not dropped.
	store.failWrite = errors.New("disk busy")
	clk.Set(base.Add(605 * time.Second))
	h.Step(ctx)
	if len(store.rollups10m) != 0 {
		t.Fatalf("expected 0 10m rollups during DB failure, got %d", len(store.rollups10m))
	}

	// DB recovers within the same 10m window: next Step must persist the failed 10m bucket.
	store.failWrite = nil
	clk.Set(base.Add(610 * time.Second))
	h.Step(ctx)
	if len(store.rollups10m) != 1 {
		t.Fatalf("expected failed 10m bucket to retry and persist, got %d", len(store.rollups10m))
	}
	r := store.rollups10m[0]
	if r.BucketTS != base.Unix() || r.SampleCount != 2 || r.CPUAvg == nil || math.Abs(*r.CPUAvg-50) > 1e-6 {
		t.Fatalf("unexpected retried 10m rollup: %+v", r)
	}
}
