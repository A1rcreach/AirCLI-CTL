// Package telemetry implements the Sentinel real-time host telemetry hub:
// unified Envelope ingestion, in-memory LiveState + FastRing, streaming
// 1-minute accumulators, dual-tier SQLite rollups (1m/48h + 10m/30d),
// automatic batched retention pruning, monthly traffic accounting,
// offline/threshold alerting, and authorized live streaming.
package telemetry

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/air-kit/go/authz/schema"
)

// LocalNodeID is the canonical telemetry node_id of the local control-plane
// host when running in standalone mode (Hub disabled, not enrolled as a spoke).
const LocalNodeID = "local"

// LocalTarget identifies the active telemetry lane for the local control-plane host.
type LocalTarget struct {
	NodeID string
	Active bool
}

const (
	defaultRingCapacity   = 450 // ~15 minutes at 2s intervals
	defaultSampleInterval = 2 * time.Second
	offlineAfterSec       = 15
	alertCooldownSec      = 300
	retention1mSec        = 48 * 3600
	retention10mSec       = 30 * 24 * 3600
	pruneEverySec         = 3600
	pruneBatchLimit       = 5000
	rawWindowMaxSec       = 15 * 60
	rollup1mWindowMaxSec  = 48 * 3600
)

// Declared field sets for air-kit/go/authz FieldSet authorization.
var (
	CoreFields = []string{
		"node_id", "ts", "online",
		"cpu_percent", "cpu_user_pct", "cpu_system_pct", "cpu_iowait_pct", "cpu_steal_pct", "cpu_irq_pct",
		"load1", "load5", "load15",
		"mem_used_bytes", "mem_total_bytes", "mem_available_bytes", "mem_cached_bytes", "mem_buffers_bytes",
		"swap_used_bytes", "swap_total_bytes",
		"disk_used_bytes", "disk_total_bytes", "disk_mount", "disk_inode_used_pct",
		"net_rx_bps", "net_tx_bps", "net_rx_total_bytes", "net_tx_total_bytes",
		"uptime_sec", "static",
	}
	DetailFields = []string{
		"mounts", "nics",
		"disk_read_bps", "disk_write_bps", "disk_read_iops", "disk_write_iops", "disk_io_util_pct",
		"tcp_conn", "udp_conn", "tcp_established",
		"fd_used", "fd_max", "process_count", "thread_count",
		"psi_cpu_some", "psi_mem_some", "psi_io_some", "clock_synced", "capabilities",
	}
	AllFields = append(slices.Clone(CoreFields), DetailFields...)
)

type fastFrame struct {
	CPUPercent        *float64 `json:"cpu_percent,omitempty"`
	CPUUserPct        *float64 `json:"cpu_user_pct,omitempty"`
	CPUSystemPct      *float64 `json:"cpu_system_pct,omitempty"`
	CPUIOWaitPct      *float64 `json:"cpu_iowait_pct,omitempty"`
	CPUStealPct       *float64 `json:"cpu_steal_pct,omitempty"`
	CPUIRQPct         *float64 `json:"cpu_irq_pct,omitempty"`
	Load1             *float64 `json:"load1,omitempty"`
	Load5             *float64 `json:"load5,omitempty"`
	Load15            *float64 `json:"load15,omitempty"`
	MemUsedBytes      *uint64  `json:"mem_used_bytes,omitempty"`
	MemTotalBytes     *uint64  `json:"mem_total_bytes,omitempty"`
	MemAvailableBytes *uint64  `json:"mem_available_bytes,omitempty"`
	MemCachedBytes    *uint64  `json:"mem_cached_bytes,omitempty"`
	MemBuffersBytes   *uint64  `json:"mem_buffers_bytes,omitempty"`
	SwapUsedBytes     *uint64  `json:"swap_used_bytes,omitempty"`
	SwapTotalBytes    *uint64  `json:"swap_total_bytes,omitempty"`
	NetRxBytesPerSec  *float64 `json:"net_rx_bps,omitempty"`
	NetTxBytesPerSec  *float64 `json:"net_tx_bps,omitempty"`
	NetRxTotalBytes   *uint64  `json:"net_rx_total_bytes,omitempty"`
	NetTxTotalBytes   *uint64  `json:"net_tx_total_bytes,omitempty"`
	UptimeSec         *int64   `json:"uptime_sec,omitempty"`
}

type slowFrame struct {
	DiskUsedBytes    *uint64                  `json:"disk_used_bytes,omitempty"`
	DiskTotalBytes   *uint64                  `json:"disk_total_bytes,omitempty"`
	DiskMount        string                   `json:"disk_mount,omitempty"`
	DiskInodeUsedPct *float64                 `json:"disk_inode_used_pct,omitempty"`
	Mounts           []api.NodeTelemetryMount `json:"mounts,omitempty"`
	DiskReadBps      *float64                 `json:"disk_read_bps,omitempty"`
	DiskWriteBps     *float64                 `json:"disk_write_bps,omitempty"`
	DiskReadIOPS     *float64                 `json:"disk_read_iops,omitempty"`
	DiskWriteIOPS    *float64                 `json:"disk_write_iops,omitempty"`
	DiskIOUtilPct    *float64                 `json:"disk_io_util_pct,omitempty"`
	NICs             []api.NodeTelemetryNIC   `json:"nics,omitempty"`
	TCPConn          *uint64                  `json:"tcp_conn,omitempty"`
	UDPConn          *uint64                  `json:"udp_conn,omitempty"`
	TCPEstablished   *uint64                  `json:"tcp_established,omitempty"`
	FDUsed           *uint64                  `json:"fd_used,omitempty"`
	FDMax            *uint64                  `json:"fd_max,omitempty"`
	ProcessCount     *uint64                  `json:"process_count,omitempty"`
	ThreadCount      *uint64                  `json:"thread_count,omitempty"`
	PSICPUSome       *float64                 `json:"psi_cpu_some,omitempty"`
	PSIMemSome       *float64                 `json:"psi_mem_some,omitempty"`
	PSIIOSome        *float64                 `json:"psi_io_some,omitempty"`
	ClockSynced      *bool                    `json:"clock_synced,omitempty"`
}

type seriesRing struct {
	buf  []api.TelemetrySeriesPoint
	head int
	full bool
}

func newSeriesRing(cap int) *seriesRing {
	return &seriesRing{buf: make([]api.TelemetrySeriesPoint, cap)}
}

func (r *seriesRing) push(p api.TelemetrySeriesPoint) {
	r.buf[r.head] = p
	r.head = (r.head + 1) % len(r.buf)
	if r.head == 0 {
		r.full = true
	}
}

func (r *seriesRing) all() []api.TelemetrySeriesPoint {
	if !r.full {
		out := make([]api.TelemetrySeriesPoint, r.head)
		copy(out, r.buf[:r.head])
		return out
	}
	out := make([]api.TelemetrySeriesPoint, len(r.buf))
	n := copy(out, r.buf[r.head:])
	copy(out[n:], r.buf[:r.head])
	return out
}

type nodeState struct {
	nodeID        string
	ring          *seriesRing
	static        *api.NodeTelemetryStatic
	fast          *fastFrame
	slow          *slowFrame
	caps          *api.NodeTelemetryCapabilities
	lastSeen      int64
	alerts        *nodeAlertMachine
	curAcc        *minuteAccumulator
	readyRollups  []port.TelemetryRollupRow
	last10mBucket int64
	lastRxTot     *uint64
	lastTxTot     *uint64
	trafficDirty  bool
}

func (ns *nodeState) snapshot(nowUnix int64) api.NodeTelemetrySnapshot {
	online := ns.lastSeen > 0 && (nowUnix == 0 || nowUnix-ns.lastSeen <= offlineAfterSec)
	snap := api.NodeTelemetrySnapshot{
		NodeID:        ns.nodeID,
		TimestampUnix: ns.lastSeen,
		Online:        online,
		Static:        ns.static,
		Capabilities:  ns.caps,
	}
	if ns.fast != nil {
		f := ns.fast
		snap.CPUPercent = f.CPUPercent
		snap.CPUUserPct = f.CPUUserPct
		snap.CPUSystemPct = f.CPUSystemPct
		snap.CPUIOWaitPct = f.CPUIOWaitPct
		snap.CPUStealPct = f.CPUStealPct
		snap.CPUIRQPct = f.CPUIRQPct
		snap.Load1 = f.Load1
		snap.Load5 = f.Load5
		snap.Load15 = f.Load15
		snap.MemUsedBytes = f.MemUsedBytes
		snap.MemTotalBytes = f.MemTotalBytes
		snap.MemAvailableBytes = f.MemAvailableBytes
		snap.MemCachedBytes = f.MemCachedBytes
		snap.MemBuffersBytes = f.MemBuffersBytes
		snap.SwapUsedBytes = f.SwapUsedBytes
		snap.SwapTotalBytes = f.SwapTotalBytes
		snap.NetRxBytesPerSec = f.NetRxBytesPerSec
		snap.NetTxBytesPerSec = f.NetTxBytesPerSec
		snap.NetRxTotalBytes = f.NetRxTotalBytes
		snap.NetTxTotalBytes = f.NetTxTotalBytes
		snap.UptimeSec = f.UptimeSec
	}
	if ns.slow != nil {
		s := ns.slow
		snap.DiskUsedBytes = s.DiskUsedBytes
		snap.DiskTotalBytes = s.DiskTotalBytes
		snap.DiskMount = s.DiskMount
		snap.DiskInodeUsedPct = s.DiskInodeUsedPct
		snap.Mounts = s.Mounts
		snap.NICs = s.NICs
		snap.DiskReadBps = s.DiskReadBps
		snap.DiskWriteBps = s.DiskWriteBps
		snap.DiskReadIOPS = s.DiskReadIOPS
		snap.DiskWriteIOPS = s.DiskWriteIOPS
		snap.DiskIOUtilPct = s.DiskIOUtilPct
		snap.TCPConn = s.TCPConn
		snap.UDPConn = s.UDPConn
		snap.TCPEstablished = s.TCPEstablished
		snap.FDUsed = s.FDUsed
		snap.FDMax = s.FDMax
		snap.ProcessCount = s.ProcessCount
		snap.ThreadCount = s.ThreadCount
		snap.PSICPUSome = s.PSICPUSome
		snap.PSIMemSome = s.PSIMemSome
		snap.PSIIOSome = s.PSIIOSome
		snap.ClockSynced = s.ClockSynced
	}
	return snap
}

func (ns *nodeState) fastToSeriesPoint(ts int64, f *fastFrame) api.TelemetrySeriesPoint {
	p := api.TelemetrySeriesPoint{
		TimestampUnix: ts,
		SampleCount:   1,
		CPUAvg:        f.CPUPercent,
		CPUMax:        f.CPUPercent,
		CPUIOWaitAvg:  f.CPUIOWaitPct,
		CPUStealAvg:   f.CPUStealPct,
		Load1Avg:      f.Load1,
		Load1Max:      f.Load1,
		MemUsedAvg:    f.MemUsedBytes,
		MemUsedMax:    f.MemUsedBytes,
		MemTotal:      f.MemTotalBytes,
		SwapUsedMax:   f.SwapUsedBytes,
		SwapTotal:     f.SwapTotalBytes,
		NetRxBpsAvg:   f.NetRxBytesPerSec,
		NetRxBpsMax:   f.NetRxBytesPerSec,
		NetTxBpsAvg:   f.NetTxBytesPerSec,
		NetTxBpsMax:   f.NetTxBytesPerSec,
	}
	if ns.slow != nil {
		p.DiskUsedMax = ns.slow.DiskUsedBytes
		p.DiskTotal = ns.slow.DiskTotalBytes
		p.DiskIOUtilAvg = ns.slow.DiskIOUtilPct
		p.DiskReadBpsAvg = ns.slow.DiskReadBps
		p.DiskWriteBpsAvg = ns.slow.DiskWriteBps
		p.TCPEstabMax = ns.slow.TCPEstablished
		p.PSICPUAvg = ns.slow.PSICPUSome
		p.PSIIOAvg = ns.slow.PSIIOSome
	}
	return p
}

// Hub aggregates Sentinel frames per node in memory, runs the local Sentinel
// lane, persists dual-tier SQLite rollups and monthly traffic, fires alerts,
// and serves authorized RPC and live SSE queries.
type Hub struct {
	capacity       int
	Clock          clock.Clock
	Store          port.UnitOfWork[port.TelemetryRepo]
	Alert          func(ctx context.Context, nodeID, topic, severity, key string, args map[string]any)
	RunLocal       func(ctx context.Context, interval time.Duration, emit func(raw []byte) error) error
	LocalIdentity  func(ctx context.Context) (LocalTarget, error)
	SampleTop      func(ctx context.Context, limit int) (api.NodeTelemetryTopResult, error)
	SampleInterval time.Duration
	AlertPolicy    AlertPolicy

	localMu     sync.Mutex
	mu          sync.RWMutex
	localNodeID string
	nodes       map[string]*nodeState
	subs        map[chan api.NodeTelemetrySnapshot]struct{}
	lastPruneAt int64
}

// NewHub creates a Sentinel Hub with the given per-node ring capacity (default 450).
func NewHub(capacity int) *Hub {
	if capacity <= 0 {
		capacity = defaultRingCapacity
	}
	return &Hub{
		capacity:    capacity,
		AlertPolicy: DefaultAlertPolicy(),
		nodes:       map[string]*nodeState{},
		subs:        map[chan api.NodeTelemetrySnapshot]struct{}{},
	}
}

func (h *Hub) Name() string { return "telemetry" }

func (h *Hub) Ops() []module.OpDef {
	kind := module.Kind(module.Node)
	auth := schema.ActionMeta{Mode: schema.ModeAuthorized}
	authFields := schema.ActionMeta{Mode: schema.ModeAuthorized, DeclaredFields: slices.Clone(AllFields)}
	return []module.OpDef{
		{Op: api.OpNodeTelemetryLatest, Meta: authFields, Effect: module.Read, Resource: kind, Handler: h.opLatest},
		{Op: api.OpNodeTelemetrySeries, Meta: auth, Effect: module.Read, Resource: kind, Handler: h.opSeries},
		{Op: api.OpNodeTelemetryTraffic, Meta: auth, Effect: module.Read, Resource: kind, Handler: h.opTraffic},
		{Op: api.OpNodeTelemetryStream, Meta: authFields, Effect: module.Read, Resource: kind, Handler: h.opStream},
		{Op: api.OpNodeTelemetryTop, Meta: auth, Effect: module.Read, Resource: kind, Handler: h.opTop},
	}
}

func (h *Hub) nowTime() time.Time {
	if h.Clock != nil {
		return h.Clock.Now()
	}
	return time.Unix(0, 0)
}

func (h *Hub) getOrCreateLocked(nodeID string) *nodeState {
	ns, ok := h.nodes[nodeID]
	if !ok {
		ns = &nodeState{
			nodeID: nodeID,
			ring:   newSeriesRing(h.capacity),
			alerts: newNodeAlertMachine(),
		}
		h.nodes[nodeID] = ns
	}
	return ns
}

// Ingest decodes one raw JSON SentinelEnvelope from nodeID and updates state.
// Matches node.TelemetrySink.
func (h *Hub) Ingest(_ context.Context, nodeID string, raw []byte) {
	if nodeID == "" || len(raw) == 0 {
		return
	}
	var env api.SentinelEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Kind == "" {
		return
	}
	env.NodeID = nodeID
	if env.TS == 0 {
		env.TS = h.nowTime().Unix()
	}
	h.IngestEnvelope(env)
}

// IngestEnvelope applies one typed SentinelEnvelope to node state and broadcasts
// updated live snapshots.
func (h *Hub) IngestEnvelope(env api.SentinelEnvelope) {
	if env.NodeID == "" || env.Kind == "" {
		return
	}
	ts := env.TS
	if ts == 0 {
		ts = h.nowTime().Unix()
	}
	bucket := (ts / 60) * 60

	h.mu.Lock()
	ns := h.getOrCreateLocked(env.NodeID)
	ns.lastSeen = ts
	var onlineRecovered *pendingAlert
	if ns.alerts != nil {
		onlineRecovered = ns.alerts.onSample(env.NodeID, h.AlertPolicy)
	}

	ensureBucket := func() {
		if ns.curAcc == nil {
			ns.curAcc = newMinuteAccumulator(bucket)
		} else if bucket > ns.curAcc.bucketTS {
			ns.readyRollups = append(ns.readyRollups, ns.curAcc.toRow(env.NodeID))
			ns.curAcc = newMinuteAccumulator(bucket)
		}
	}

	broadcast := false
	switch env.Kind {
	case "static":
		var st api.NodeTelemetryStatic
		if err := json.Unmarshal(env.Data, &st); err == nil {
			ns.static = &st
			broadcast = true
		}
	case "fast":
		var f fastFrame
		if err := json.Unmarshal(env.Data, &f); err == nil {
			ns.fast = &f
			ns.ring.push(ns.fastToSeriesPoint(ts, &f))
			ensureBucket()
			if ns.curAcc.bucketTS == bucket {
				ns.curAcc.addFast(&f)
			}
			if f.NetRxTotalBytes != nil && f.NetTxTotalBytes != nil {
				ns.lastRxTot = f.NetRxTotalBytes
				ns.lastTxTot = f.NetTxTotalBytes
				ns.trafficDirty = true
			}
			broadcast = true
		}
	case "slow":
		var s slowFrame
		if err := json.Unmarshal(env.Data, &s); err == nil {
			ns.slow = &s
			ensureBucket()
			if ns.curAcc.bucketTS == bucket {
				ns.curAcc.addSlow(&s)
			}
			broadcast = true
		}
	case "cap":
		var caps api.NodeTelemetryCapabilities
		if err := json.Unmarshal(env.Data, &caps); err == nil {
			ns.caps = &caps
			broadcast = true
		}
	}

	if broadcast {
		snap := ns.snapshot(ts)
		for ch := range h.subs {
			select {
			case ch <- snap:
			default:
			}
		}
	}
	h.mu.Unlock()
	if onlineRecovered != nil && h.Alert != nil {
		h.Alert(context.Background(), onlineRecovered.nodeID, onlineRecovered.topic, onlineRecovered.severity, onlineRecovered.key, onlineRecovered.args)
	}
}

// Forget evicts nodeID from in-memory telemetry state.
func (h *Hub) Forget(nodeID string) {
	if nodeID == "" {
		return
	}
	h.mu.Lock()
	delete(h.nodes, nodeID)
	if h.localNodeID == nodeID {
		h.localNodeID = ""
	}
	h.mu.Unlock()
}

func (h *Hub) rekeyMemoryLocked(fromID, toID string) {
	if fromID == "" || toID == "" || fromID == toID {
		return
	}
	oldNS, ok := h.nodes[fromID]
	if !ok {
		return
	}
	dstNS, dstOK := h.nodes[toID]
	if !dstOK {
		oldNS.nodeID = toID
		h.nodes[toID] = oldNS
	} else {
		for _, p := range oldNS.ring.all() {
			dstNS.ring.push(p)
		}
		if dstNS.static == nil {
			dstNS.static = oldNS.static
		}
		if dstNS.fast == nil {
			dstNS.fast = oldNS.fast
		}
		if dstNS.slow == nil {
			dstNS.slow = oldNS.slow
		}
		for _, r := range oldNS.readyRollups {
			r.NodeID = toID
			dstNS.readyRollups = append(dstNS.readyRollups, r)
		}
	}
	delete(h.nodes, fromID)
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
		}
	}
	h.localNodeID = nextID
	h.mu.Unlock()
	if rekeyFrom != "" && nextID != "" {
		h.rekeyStore(ctx, rekeyFrom, nextID)
	}
}

// ReconcileLocal migrates persisted and in-memory local telemetry from fromID
// to toID on standalone <-> hub mode transitions.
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
}

// resolveLocalTarget resolves the active local node_id and reconciles identity changes.
func (h *Hub) resolveLocalTarget(ctx context.Context) string {
	h.localMu.Lock()
	defer h.localMu.Unlock()
	target := LocalTarget{NodeID: LocalNodeID, Active: true}
	if h.LocalIdentity != nil {
		t, err := h.LocalIdentity(ctx)
		if err != nil {
			return ""
		}
		target = t
	}
	nextID := ""
	if target.Active {
		nextID = target.NodeID
	}
	h.reconcileLocalIdentity(ctx, nextID)
	return nextID
}

// Run ticks every 5s to evaluate alerts, persist dual-tier rollups and monthly
// traffic, prune expired buckets, and drives the local Sentinel agent lane.
func (h *Hub) Run(ctx context.Context) {
	stepTicker := time.NewTicker(5 * time.Second)
	defer stepTicker.Stop()

	if h.RunLocal != nil {
		interval := h.SampleInterval
		if interval <= 0 {
			interval = defaultSampleInterval
		}
		go func() {
			_ = h.RunLocal(ctx, interval, func(raw []byte) error {
				nodeID := h.resolveLocalTarget(ctx)
				if nodeID == "" {
					return nil
				}
				h.Ingest(ctx, nodeID, raw)
				return nil
			})
		}()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-stepTicker.C:
			h.Step(ctx)
		}
	}
}

// Step performs one evaluation, rollup persistence, 10m aggregation, and
// hourly retention pruning pass (exposed for deterministic tests).
func (h *Hub) Step(ctx context.Context) {
	nowT := h.nowTime()
	now := nowT.Unix()
	month := nowT.UTC().Format("2006-01")
	curBucket1m := (now / 60) * 60
	curBucket10m := (now / 600) * 600

	type pendingTraffic struct {
		nodeID       string
		rxTot, txTot uint64
	}
	type pending10m struct {
		nodeID    string
		bucket10m int64
	}

	var alerts []pendingAlert
	var rollups []port.TelemetryRollupRow
	var traffics []pendingTraffic
	var aggs10m []pending10m
	var doPrune bool

	h.mu.Lock()
	for id, ns := range h.nodes {
		if ns.alerts == nil {
			ns.alerts = newNodeAlertMachine()
		}
		alerts = append(alerts, ns.alerts.evaluate(id, now, ns.lastSeen, ns.snapshot(now), h.AlertPolicy)...)

		// Flush completed 1m buckets (either rolled over on Ingest or older than curBucket1m).
		if ns.curAcc != nil && curBucket1m > ns.curAcc.bucketTS {
			ns.readyRollups = append(ns.readyRollups, ns.curAcc.toRow(id))
			ns.curAcc = nil
		}
		if len(ns.readyRollups) > 0 {
			rollups = append(rollups, ns.readyRollups...)
			ns.readyRollups = nil
		}
		if ns.trafficDirty && ns.lastRxTot != nil && ns.lastTxTot != nil {
			traffics = append(traffics, pendingTraffic{nodeID: id, rxTot: *ns.lastRxTot, txTot: *ns.lastTxTot})
			ns.trafficDirty = false
		}
		if curBucket10m > 0 && ns.last10mBucket != curBucket10m {
			prev10m := curBucket10m - 600
			if ns.last10mBucket > 0 && prev10m >= 0 {
				aggs10m = append(aggs10m, pending10m{nodeID: id, bucket10m: prev10m})
			}
			ns.last10mBucket = curBucket10m
		}
	}
	if now > 0 && (h.lastPruneAt == 0 || now-h.lastPruneAt >= pruneEverySec) {
		h.lastPruneAt = now
		doPrune = true
	}
	h.mu.Unlock()

	if h.Alert != nil {
		for _, a := range alerts {
			h.Alert(ctx, a.nodeID, a.topic, a.severity, a.key, a.args)
		}
	}
	if h.Store != nil && (len(rollups) > 0 || len(traffics) > 0 || len(aggs10m) > 0 || doPrune) {
		_ = h.Store.Write(ctx, func(r port.TelemetryRepo) error {
			for _, row := range rollups {
				if err := r.UpsertRollup1m(row); err != nil {
					return err
				}
			}
			for _, tr := range traffics {
				if err := r.RecordTrafficSample(tr.nodeID, month, tr.rxTot, tr.txTot, now); err != nil {
					return err
				}
			}
			for _, a := range aggs10m {
				row, ok, err := r.Aggregate1mTo10m(a.nodeID, a.bucket10m)
				if err != nil {
					return err
				}
				if ok {
					if err := r.UpsertRollup10m(row); err != nil {
						return err
					}
				}
			}
			if doPrune && now > retention1mSec {
				if _, err := r.PruneRollup1m(now-retention1mSec, pruneBatchLimit); err != nil {
					return err
				}
			}
			if doPrune && now > retention10mSec {
				if _, err := r.PruneRollup10m(now-retention10mSec, pruneBatchLimit); err != nil {
					return err
				}
			}
			return nil
		})
	}
}

// Latest returns the most recent merged snapshot for nodeID.
func (h *Hub) Latest(nodeID string) (api.NodeTelemetrySnapshot, bool) {
	now := h.nowTime().Unix()
	h.mu.RLock()
	defer h.mu.RUnlock()
	ns, ok := h.nodes[nodeID]
	if !ok {
		return api.NodeTelemetrySnapshot{}, false
	}
	return ns.snapshot(now), true
}

// AllLatest returns the latest merged snapshot for every reporting node.
func (h *Hub) AllLatest() map[string]api.NodeTelemetrySnapshot {
	now := h.nowTime().Unix()
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make(map[string]api.NodeTelemetrySnapshot, len(h.nodes))
	for id, ns := range h.nodes {
		out[id] = ns.snapshot(now)
	}
	return out
}

// Series returns the in-memory raw FastRing points for nodeID.
func (h *Hub) Series(nodeID string) []api.TelemetrySeriesPoint {
	h.mu.RLock()
	defer h.mu.RUnlock()
	ns, ok := h.nodes[nodeID]
	if !ok {
		return nil
	}
	return ns.ring.all()
}

// Subscribe returns a buffered channel receiving live NodeTelemetrySnapshot updates.
func (h *Hub) Subscribe() (<-chan api.NodeTelemetrySnapshot, func()) {
	ch := make(chan api.NodeTelemetrySnapshot, 64)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}
}

func rollupRowToPoint(r port.TelemetryRollupRow) api.TelemetrySeriesPoint {
	return api.TelemetrySeriesPoint{
		TimestampUnix:   r.BucketTS,
		SampleCount:     r.SampleCount,
		CPUAvg:          r.CPUAvg,
		CPUMax:          r.CPUMax,
		CPUIOWaitAvg:    r.CPUIOWaitAvg,
		CPUStealAvg:     r.CPUStealAvg,
		Load1Avg:        r.Load1Avg,
		Load1Max:        r.Load1Max,
		MemUsedAvg:      r.MemUsedAvg,
		MemUsedMax:      r.MemUsedMax,
		MemTotal:        r.MemTotal,
		SwapUsedMax:     r.SwapUsedMax,
		SwapTotal:       r.SwapTotal,
		DiskUsedMax:     r.DiskUsedMax,
		DiskTotal:       r.DiskTotal,
		DiskIOUtilAvg:   r.DiskIOUtilAvg,
		DiskReadBpsAvg:  r.DiskReadBpsAvg,
		DiskWriteBpsAvg: r.DiskWriteBpsAvg,
		NetRxBpsAvg:     r.NetRxBpsAvg,
		NetRxBpsMax:     r.NetRxBpsMax,
		NetTxBpsAvg:     r.NetTxBpsAvg,
		NetTxBpsMax:     r.NetTxBpsMax,
		TCPEstabMax:     r.TCPEstabMax,
		PSICPUAvg:       r.PSICPUAvg,
		PSIIOAvg:        r.PSIIOAvg,
	}
}

func nodeVisible(c *module.Call, nodeID string) bool {
	if c == nil || c.Caller.TokenScopes == nil || len(c.Caller.TokenScopes.Nodes) == 0 {
		return true
	}
	return slices.Contains(c.Caller.TokenScopes.Nodes, nodeID)
}

func (h *Hub) resolveQueryNodeID(nodeID string) string {
	if nodeID == LocalNodeID {
		h.mu.RLock()
		if h.localNodeID != "" {
			nodeID = h.localNodeID
		}
		h.mu.RUnlock()
	}
	return nodeID
}

func (h *Hub) opLatest(c *module.Call) (any, error) {
	latest := h.AllLatest()
	ids := make([]string, 0, len(latest))
	for id := range latest {
		if nodeVisible(c, id) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	out := make([]api.NodeTelemetrySnapshot, 0, len(ids))
	for _, id := range ids {
		out = append(out, latest[id])
	}
	return out, nil
}

func (h *Hub) opSeries(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeTelemetrySeriesParams)
	if p.NodeID == "" {
		return nil, fault.User(fault.Invalid, "err.detail.node.id_required", nil, "node_id required")
	}
	nodeID := h.resolveQueryNodeID(p.NodeID)
	now := h.nowTime().Unix()
	until := p.Until
	if until <= 0 {
		until = now
	}
	span := int64(0)
	if p.Since > 0 && until >= p.Since {
		span = until - p.Since
	}

	// Route by requested window: <=15m raw ring, <=48h 1m rollup, >48h 10m rollup.
	if h.Store != nil && span > rawWindowMaxSec {
		res := "1m"
		var rows []port.TelemetryRollupRow
		if err := h.Store.Read(c.Ctx, func(r port.TelemetryRepo) error {
			var err error
			if span > rollup1mWindowMaxSec {
				res = "10m"
				rows, err = r.ListRollup10m(nodeID, p.Since, p.Until)
			} else {
				rows, err = r.ListRollup1m(nodeID, p.Since, p.Until)
			}
			return err
		}); err != nil {
			return nil, err
		}
		pts := make([]api.TelemetrySeriesPoint, 0, len(rows))
		for _, r := range rows {
			pts = append(pts, rollupRowToPoint(r))
		}
		return api.NodeTelemetrySeriesResult{NodeID: p.NodeID, Resolution: res, Points: pts}, nil
	}

	pts := []api.TelemetrySeriesPoint{}
	for _, pt := range h.Series(nodeID) {
		if (p.Since == 0 || pt.TimestampUnix >= p.Since) && (p.Until == 0 || pt.TimestampUnix <= p.Until) {
			pts = append(pts, pt)
		}
	}
	return api.NodeTelemetrySeriesResult{NodeID: p.NodeID, Resolution: "raw", Points: pts}, nil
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
		if !nodeVisible(c, r.NodeID) {
			continue
		}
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

func (h *Hub) opStream(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeTelemetryStreamParams)
	filterNode := p.NodeID
	if filterNode == "" {
		filterNode = c.NodeID
	}
	if filterNode != "" {
		filterNode = h.resolveQueryNodeID(filterNode)
	}
	ch, unsub := h.Subscribe()
	defer unsub()

	for {
		select {
		case <-c.Ctx.Done():
			return nil, nil
		case snap, open := <-ch:
			if !open {
				return nil, nil
			}
			if filterNode != "" && snap.NodeID != filterNode {
				continue
			}
			if !nodeVisible(c, snap.NodeID) {
				continue
			}
			if err := c.Emit(snap); err != nil {
				return nil, err
			}
		}
	}
}

func (h *Hub) opTop(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeTelemetryTopParams)
	if h.SampleTop == nil {
		return nil, fault.User(fault.Unsupported, "err.detail.unsupported", nil, "on-demand process diagnostics unavailable")
	}
	res, err := h.SampleTop(c.Ctx, p.Limit)
	if err != nil {
		return nil, err
	}
	nodeID := p.NodeID
	if nodeID == "" {
		nodeID = c.NodeID
	}
	if nodeID == "" {
		h.mu.RLock()
		nodeID = h.localNodeID
		h.mu.RUnlock()
	}
	if nodeID == "" {
		nodeID = LocalNodeID
	}
	res.NodeID = nodeID
	if res.TimestampUnix == 0 {
		res.TimestampUnix = h.nowTime().Unix()
	}
	if res.ByCPU == nil {
		res.ByCPU = []api.NodeTelemetryProcess{}
	}
	if res.ByMem == nil {
		res.ByMem = []api.NodeTelemetryProcess{}
	}
	return res, nil
}
