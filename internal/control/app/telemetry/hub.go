// Package telemetry implements the Hub's real-time Komari-grade host
// telemetry ring buffer, 1-minute SQLite rollups, monthly traffic tracking,
// threshold/offline alerting, and live SSE broadcast hub.
package telemetry

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

// Sample is one whole-host telemetry point ingested from a node.
type Sample struct {
	NodeID           string  `json:"node_id"`
	TimestampUnix    int64   `json:"ts"`
	CPUPercent       float64 `json:"cpu_percent"`
	Load1            float64 `json:"load1"`
	Load5            float64 `json:"load5"`
	Load15           float64 `json:"load15"`
	MemUsedBytes     uint64  `json:"mem_used_bytes"`
	MemTotalBytes    uint64  `json:"mem_total_bytes"`
	SwapUsedBytes    uint64  `json:"swap_used_bytes"`
	SwapTotalBytes   uint64  `json:"swap_total_bytes"`
	DiskUsedBytes    uint64  `json:"disk_used_bytes"`
	DiskTotalBytes   uint64  `json:"disk_total_bytes"`
	NetRxBytesPerSec float64 `json:"net_rx_bps"`
	NetTxBytesPerSec float64 `json:"net_tx_bps"`
	NetRxTotalBytes  uint64  `json:"net_rx_total_bytes"`
	NetTxTotalBytes  uint64  `json:"net_tx_total_bytes"`
	UptimeSec        int64   `json:"uptime_sec"`
}

const (
	defaultRingCapacity = 450 // ~15 minutes at 2s intervals
	offlineAfterSec     = 15
	alertCooldownSec    = 300
)

type ring struct {
	buf  []Sample
	head int
	full bool
}

func newRing(cap int) *ring {
	return &ring{buf: make([]Sample, cap)}
}

func (r *ring) push(s Sample) {
	r.buf[r.head] = s
	r.head = (r.head + 1) % len(r.buf)
	if r.head == 0 {
		r.full = true
	}
}

func (r *ring) latest() (Sample, bool) {
	if !r.full && r.head == 0 {
		return Sample{}, false
	}
	idx := r.head - 1
	if idx < 0 {
		idx = len(r.buf) - 1
	}
	return r.buf[idx], true
}

func (r *ring) all() []Sample {
	if !r.full {
		out := make([]Sample, r.head)
		copy(out, r.buf[:r.head])
		return out
	}
	out := make([]Sample, len(r.buf))
	n := copy(out, r.buf[r.head:])
	copy(out[n:], r.buf[:r.head])
	return out
}

type nodeAlertState struct {
	lastSeen       int64
	offlineAlerted bool
	lastThreshAt   int64
	lastBucket     int64
}

// Hub stores recent telemetry points per node in memory, persists 1m rollups
// and monthly traffic, fires offline/threshold alerts, and notifies subscribers.
type Hub struct {
	capacity int
	Clock    clock.Clock
	Store    port.UnitOfWork[port.TelemetryRepo]
	Alert    func(ctx context.Context, nodeID, topic, severity, key string, args map[string]any)

	mu     sync.RWMutex
	nodes  map[string]*ring
	states map[string]*nodeAlertState
	subs   map[chan Sample]struct{}
}

// NewHub creates a TelemetryHub with the given per-node ring capacity (default 450).
func NewHub(capacity int) *Hub {
	if capacity <= 0 {
		capacity = defaultRingCapacity
	}
	return &Hub{
		capacity: capacity,
		nodes:    map[string]*ring{},
		states:   map[string]*nodeAlertState{},
		subs:     map[chan Sample]struct{}{},
	}
}

func (h *Hub) Name() string { return "telemetry" }

func (h *Hub) Ops() []module.OpDef {
	kind := module.Kind(policy.Node)
	return []module.OpDef{
		{Op: api.OpNodeTelemetryLatest, Class: policy.AdminOnly, Effect: module.Read, Resource: kind, Handler: h.opLatest},
		{Op: api.OpNodeTelemetrySeries, Class: policy.AdminOnly, Effect: module.Read, Resource: kind, Handler: h.opSeries},
		{Op: api.OpNodeTelemetryTraffic, Class: policy.AdminOnly, Effect: module.Read, Resource: kind, Handler: h.opTraffic},
	}
}

func (h *Hub) nowTime() time.Time {
	if h.Clock != nil {
		return h.Clock.Now()
	}
	return time.Unix(0, 0)
}

// Ingest decodes a raw JSON telemetry frame from nodeID and records it.
// Matches node.TelemetrySink.
func (h *Hub) Ingest(_ context.Context, nodeID string, raw []byte) {
	var s Sample
	if err := json.Unmarshal(raw, &s); err != nil {
		return
	}
	s.NodeID = nodeID
	if s.TimestampUnix == 0 && h.Clock != nil {
		s.TimestampUnix = h.Clock.Now().Unix()
	}
	h.Record(s)
}

// Record stores s in nodeID's ring buffer and broadcasts to non-blocking subscribers.
func (h *Hub) Record(s Sample) {
	h.mu.Lock()
	r, ok := h.nodes[s.NodeID]
	if !ok {
		r = newRing(h.capacity)
		h.nodes[s.NodeID] = r
	}
	r.push(s)
	st, ok := h.states[s.NodeID]
	if !ok {
		st = &nodeAlertState{}
		h.states[s.NodeID] = st
	}
	ts := s.TimestampUnix
	if ts == 0 && h.Clock != nil {
		ts = h.Clock.Now().Unix()
	}
	st.lastSeen = ts
	st.offlineAlerted = false
	for ch := range h.subs {
		select {
		case ch <- s:
		default:
		}
	}
	h.mu.Unlock()
}

// Run ticks every 5s to evaluate offline/threshold alerts and persist 1m rollups
// and monthly traffic totals.
func (h *Hub) Run(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.Step(ctx)
		}
	}
}

// Step performs one evaluation/persistence pass (exposed for deterministic tests).
func (h *Hub) Step(ctx context.Context) {
	nowT := h.nowTime()
	now := nowT.Unix()
	month := nowT.UTC().Format("2006-01")
	bucket := (now / 60) * 60

	type pendingAlert struct {
		nodeID, topic, severity, key string
		args                         map[string]any
	}
	type pendingFlush struct {
		rollup port.Telemetry1mRow
		rxTot  uint64
		txTot  uint64
	}
	var alerts []pendingAlert
	var flushes []pendingFlush

	h.mu.Lock()
	for id, r := range h.nodes {
		s, ok := r.latest()
		if !ok {
			continue
		}
		st := h.states[id]
		if st == nil {
			st = &nodeAlertState{lastSeen: s.TimestampUnix}
			h.states[id] = st
		}
		if now > 0 && st.lastSeen > 0 && now-st.lastSeen > offlineAfterSec && !st.offlineAlerted {
			st.offlineAlerted = true
			alerts = append(alerts, pendingAlert{
				nodeID: id, topic: "node.offline", severity: "critical",
				key: "notify.node.offline", args: map[string]any{"node": id},
			})
		}
		if now == 0 || now-st.lastThreshAt >= alertCooldownSec {
			var metric string
			var val float64
			if s.CPUPercent >= 95 {
				metric, val = "cpu", s.CPUPercent
			} else if s.MemTotalBytes > 0 && float64(s.MemUsedBytes)/float64(s.MemTotalBytes)*100 >= 95 {
				metric, val = "memory", float64(s.MemUsedBytes)/float64(s.MemTotalBytes)*100
			} else if s.DiskTotalBytes > 0 && float64(s.DiskUsedBytes)/float64(s.DiskTotalBytes)*100 >= 95 {
				metric, val = "disk", float64(s.DiskUsedBytes)/float64(s.DiskTotalBytes)*100
			}
			if metric != "" {
				st.lastThreshAt = now
				alerts = append(alerts, pendingAlert{
					nodeID: id, topic: "node.threshold", severity: "warning",
					key: "notify.node.threshold", args: map[string]any{"node": id, "metric": metric, "value": int(val)},
				})
			}
		}
		if h.Store != nil && bucket > 0 && st.lastBucket != bucket {
			st.lastBucket = bucket
			flushes = append(flushes, pendingFlush{
				rollup: port.Telemetry1mRow{
					NodeID:   id,
					BucketTS: bucket,
					CPUAvg:   s.CPUPercent,
					MemUsed:  s.MemUsedBytes,
					MemTotal: s.MemTotalBytes,
					DiskUsed: s.DiskUsedBytes,
					NetRxBps: s.NetRxBytesPerSec,
					NetTxBps: s.NetTxBytesPerSec,
				},
				rxTot: s.NetRxTotalBytes,
				txTot: s.NetTxTotalBytes,
			})
		}
	}
	h.mu.Unlock()

	if h.Alert != nil {
		for _, a := range alerts {
			h.Alert(ctx, a.nodeID, a.topic, a.severity, a.key, a.args)
		}
	}
	if h.Store != nil && len(flushes) > 0 {
		_ = h.Store.Write(ctx, func(r port.TelemetryRepo) error {
			for _, f := range flushes {
				if err := r.UpsertTelemetry1m(f.rollup); err != nil {
					return err
				}
				if err := r.RecordTrafficSample(f.rollup.NodeID, month, f.rxTot, f.txTot, now); err != nil {
					return err
				}
			}
			return nil
		})
	}
}

// Latest returns the most recent Sample for nodeID.
func (h *Hub) Latest(nodeID string) (Sample, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	r, ok := h.nodes[nodeID]
	if !ok {
		return Sample{}, false
	}
	return r.latest()
}

// Series returns the ordered history of recent samples for nodeID.
func (h *Hub) Series(nodeID string) []Sample {
	h.mu.RLock()
	defer h.mu.RUnlock()
	r, ok := h.nodes[nodeID]
	if !ok {
		return nil
	}
	return r.all()
}

// AllLatest returns the latest sample for every node that has reported.
func (h *Hub) AllLatest() map[string]Sample {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make(map[string]Sample, len(h.nodes))
	for id, r := range h.nodes {
		if s, ok := r.latest(); ok {
			out[id] = s
		}
	}
	return out
}

// Subscribe returns a buffered channel receiving live samples and an unsubscribe func.
func (h *Hub) Subscribe() (<-chan Sample, func()) {
	ch := make(chan Sample, 64)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}
}

func toAPISample(s Sample) api.NodeTelemetrySample {
	return api.NodeTelemetrySample{
		NodeID:           s.NodeID,
		TimestampUnix:    s.TimestampUnix,
		CPUPercent:       s.CPUPercent,
		Load1:            s.Load1,
		Load5:            s.Load5,
		Load15:           s.Load15,
		MemUsedBytes:     s.MemUsedBytes,
		MemTotalBytes:    s.MemTotalBytes,
		SwapUsedBytes:    s.SwapUsedBytes,
		SwapTotalBytes:   s.SwapTotalBytes,
		DiskUsedBytes:    s.DiskUsedBytes,
		DiskTotalBytes:   s.DiskTotalBytes,
		NetRxBytesPerSec: s.NetRxBytesPerSec,
		NetTxBytesPerSec: s.NetTxBytesPerSec,
		NetRxTotalBytes:  s.NetRxTotalBytes,
		NetTxTotalBytes:  s.NetTxTotalBytes,
		UptimeSec:        s.UptimeSec,
	}
}

func (h *Hub) opLatest(_ *module.Call) (any, error) {
	latest := h.AllLatest()
	ids := make([]string, 0, len(latest))
	for id := range latest {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]api.NodeTelemetrySample, 0, len(ids))
	for _, id := range ids {
		out = append(out, toAPISample(latest[id]))
	}
	return out, nil
}

func (h *Hub) opSeries(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeTelemetrySeriesParams)
	if p.NodeID == "" {
		return nil, fault.New(fault.Invalid, "node_id required")
	}
	var out []api.NodeTelemetrySample
	if p.Since > 0 && h.Store != nil {
		var rows []port.Telemetry1mRow
		if err := h.Store.Read(c.Ctx, func(r port.TelemetryRepo) error {
			var err error
			rows, err = r.ListTelemetry1m(p.NodeID, p.Since)
			return err
		}); err != nil {
			return nil, err
		}
		for _, r := range rows {
			out = append(out, api.NodeTelemetrySample{
				NodeID:           r.NodeID,
				TimestampUnix:    r.BucketTS,
				CPUPercent:       r.CPUAvg,
				MemUsedBytes:     r.MemUsed,
				MemTotalBytes:    r.MemTotal,
				DiskUsedBytes:    r.DiskUsed,
				NetRxBytesPerSec: r.NetRxBps,
				NetTxBytesPerSec: r.NetTxBps,
			})
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	for _, s := range h.Series(p.NodeID) {
		if p.Since == 0 || s.TimestampUnix >= p.Since {
			out = append(out, toAPISample(s))
		}
	}
	if out == nil {
		out = []api.NodeTelemetrySample{}
	}
	return out, nil
}

func (h *Hub) opTraffic(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeTelemetryTrafficParams)
	month := p.Month
	if month == "" {
		month = h.nowTime().UTC().Format("2006-01")
	}
	if h.Store == nil {
		return []api.NodeTrafficMonthly{}, nil
	}
	var rows []port.TrafficMonthlyRow
	if err := h.Store.Read(c.Ctx, func(r port.TelemetryRepo) error {
		var err error
		rows, err = r.ListTrafficMonthly(month)
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]api.NodeTrafficMonthly, 0, len(rows))
	for _, r := range rows {
		out = append(out, api.NodeTrafficMonthly{
			NodeID:    r.NodeID,
			Month:     r.Month,
			RxBytes:   r.RxBytes,
			TxBytes:   r.TxBytes,
			UpdatedAt: r.UpdatedAt,
		})
	}
	return out, nil
}
