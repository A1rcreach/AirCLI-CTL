// Package telemetry implements the Sentinel real-time host telemetry ring
// buffer, local host sampling lane, 1-minute SQLite rollups, monthly traffic
// tracking, threshold/offline alerting, and live SSE broadcast hub.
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

// LocalNodeID is the canonical telemetry node_id of the local control-plane
// host when running in standalone mode (Hub disabled, not enrolled as a spoke).
const LocalNodeID = "local"

// LocalTarget identifies the active telemetry lane for the local control-plane
// host. When Active is false (for example, while enrolled as a remote spoke),
// the local lane pauses and evicts any prior local node identity.
type LocalTarget struct {
	NodeID string
	Active bool
}

const (
	defaultRingCapacity   = 450 // ~15 minutes at 2s intervals
	defaultSampleInterval = 2 * time.Second
	offlineAfterSec       = 15
	alertCooldownSec      = 300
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

// Hub stores recent telemetry points per node in memory, runs the first-class
// local host telemetry lane, persists 1m rollups and monthly traffic, fires
// offline/threshold alerts, and notifies live subscribers.
type Hub struct {
	capacity       int
	Clock          clock.Clock
	Store          port.UnitOfWork[port.TelemetryRepo]
	Alert          func(ctx context.Context, nodeID, topic, severity, key string, args map[string]any)
	LocalSample    func(ctx context.Context) ([]byte, error)
	LocalIdentity  func(ctx context.Context) (LocalTarget, error)
	SampleInterval time.Duration

	localMu     sync.Mutex
	mu          sync.RWMutex
	localNodeID string
	nodes       map[string]*ring
	states      map[string]*nodeAlertState
	subs        map[chan Sample]struct{}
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
	auth := policy.OpMeta{Mode: policy.ModeAuthorized}
	return []module.OpDef{
		{Op: api.OpNodeTelemetryLatest, Meta: auth, Effect: module.Read, Resource: kind, Handler: h.opLatest},
		{Op: api.OpNodeTelemetrySeries, Meta: auth, Effect: module.Read, Resource: kind, Handler: h.opSeries},
		{Op: api.OpNodeTelemetryTraffic, Meta: auth, Effect: module.Read, Resource: kind, Handler: h.opTraffic},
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

// Forget evicts nodeID from the in-memory ring buffer and alert state.
func (h *Hub) Forget(nodeID string) {
	if nodeID == "" {
		return
	}
	h.mu.Lock()
	delete(h.nodes, nodeID)
	delete(h.states, nodeID)
	if h.localNodeID == nodeID {
		h.localNodeID = ""
	}
	h.mu.Unlock()
}

func (h *Hub) rekeyMemoryLocked(fromID, toID string) {
	if fromID == "" || toID == "" || fromID == toID {
		return
	}
	if oldRing, ok := h.nodes[fromID]; ok {
		dstRing, dstOK := h.nodes[toID]
		if !dstOK {
			dstRing = newRing(h.capacity)
			h.nodes[toID] = dstRing
		}
		for _, s := range oldRing.all() {
			s.NodeID = toID
			dstRing.push(s)
		}
		delete(h.nodes, fromID)
	}
	if oldSt, ok := h.states[fromID]; ok {
		if _, dstOK := h.states[toID]; !dstOK {
			h.states[toID] = oldSt
		}
		delete(h.states, fromID)
	}
}

func (h *Hub) rekeyStore(ctx context.Context, fromID, toID string) {
	if h.Store == nil || fromID == "" || toID == "" || fromID == toID {
		return
	}
	_ = h.Store.Write(ctx, func(r port.TelemetryRepo) error {
		return r.RekeyTelemetryNode(fromID, toID)
	})
}

func (h *Hub) reconcileLocalIdentity(ctx context.Context, nextID string) {
	var rekeyFrom string
	h.mu.Lock()
	if h.localNodeID != "" && h.localNodeID != nextID {
		if nextID != "" {
			rekeyFrom = h.localNodeID
			h.rekeyMemoryLocked(h.localNodeID, nextID)
		} else {
			delete(h.nodes, h.localNodeID)
			delete(h.states, h.localNodeID)
		}
	}
	h.localNodeID = nextID
	h.mu.Unlock()
	if rekeyFrom != "" && nextID != "" {
		h.rekeyStore(ctx, rekeyFrom, nextID)
	}
}

// ReconcileLocal migrates persisted and in-memory local telemetry from fromID
// to toID on standalone <-> hub mode transitions, then samples once if active.
func (h *Hub) ReconcileLocal(ctx context.Context, fromID, toID string) {
	h.localMu.Lock()
	if fromID != "" && toID != "" && fromID != toID {
		h.mu.Lock()
		h.rekeyMemoryLocked(fromID, toID)
		if h.localNodeID == fromID {
			h.localNodeID = toID
		}
		h.mu.Unlock()
		h.rekeyStore(ctx, fromID, toID)
	}
	h.localMu.Unlock()
	_ = h.SampleLocalOnce(ctx)
}

// SampleLocalOnce resolves the local host telemetry target, migrates or evicts
// any prior local identity on mode transitions, and samples one frame when active.
// Exposed for deterministic tests and immediate mode-switch reconciliation.
func (h *Hub) SampleLocalOnce(ctx context.Context) bool {
	h.localMu.Lock()
	defer h.localMu.Unlock()
	if h.LocalSample == nil {
		return false
	}
	target := LocalTarget{NodeID: LocalNodeID, Active: true}
	if h.LocalIdentity != nil {
		var err error
		target, err = h.LocalIdentity(ctx)
		if err != nil {
			return false
		}
	}
	nextID := ""
	if target.Active {
		nextID = target.NodeID
	}
	h.reconcileLocalIdentity(ctx, nextID)
	if nextID == "" {
		return false
	}
	raw, err := h.LocalSample(ctx)
	if err != nil || len(raw) == 0 {
		return false
	}
	h.Ingest(ctx, nextID, raw)
	return true
}

// Run ticks every 5s to evaluate offline/threshold alerts and persist 1m rollups
// and monthly traffic totals, and drives the local host sampling lane when
// LocalSample is configured.
func (h *Hub) Run(ctx context.Context) {
	stepTicker := time.NewTicker(5 * time.Second)
	defer stepTicker.Stop()

	var sampleC <-chan time.Time
	if h.LocalSample != nil {
		h.SampleLocalOnce(ctx)
		interval := h.SampleInterval
		if interval <= 0 {
			interval = defaultSampleInterval
		}
		sampleTicker := time.NewTicker(interval)
		defer sampleTicker.Stop()
		sampleC = sampleTicker.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-sampleC:
			h.SampleLocalOnce(ctx)
		case <-stepTicker.C:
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
		return nil, fault.User(fault.Invalid, "err.detail.node.id_required", nil, "node_id required")
	}
	nodeID := p.NodeID
	if nodeID == LocalNodeID {
		h.mu.RLock()
		if h.localNodeID != "" {
			nodeID = h.localNodeID
		}
		h.mu.RUnlock()
	}
	var out []api.NodeTelemetrySample
	if p.Since > 0 && h.Store != nil {
		var rows []port.Telemetry1mRow
		if err := h.Store.Read(c.Ctx, func(r port.TelemetryRepo) error {
			var err error
			rows, err = r.ListTelemetry1m(nodeID, p.Since)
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
	for _, s := range h.Series(nodeID) {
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
