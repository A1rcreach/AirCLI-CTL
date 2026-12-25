// Package telemetry implements the Sentinel real-time host telemetry hub:
// unified envelope ingestion, in-memory live state and ring buffer (store.go),
// streaming 1m/10m rollups and traffic accounting (accumulator.go, runner.go),
// offline/threshold alerting (alert.go), and authorized RPC/SSE queries.
package telemetry

import (
	"context"
	"log/slog"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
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

// Declared field sets for node.telemetry.latest / node.telemetry.stream
// (single source of truth in internal/api).
var (
	CoreFields   = api.TelemetryCoreFields
	DetailFields = api.TelemetryDetailFields
	AllFields    = api.TelemetryAllFields
)

// Hub coordinates Sentinel live state, persistence, alerting, and RPC/SSE queries.
type Hub struct {
	capacity        int
	Clock           clock.Clock
	Store           port.UnitOfWork[port.TelemetryRepo]
	Alert           func(ctx context.Context, ev AlertEvent)
	RunLocal        func(ctx context.Context, interval time.Duration, emit func(raw []byte) error) error
	SkipLocalStream bool
	LocalIdentity   func(ctx context.Context) (LocalTarget, error)
	SampleTop       func(ctx context.Context, limit int) (api.NodeTelemetryTopResult, error)
	SampleInterval  time.Duration
	AlertPolicy     AlertPolicy
	Log             *slog.Logger

	// Keep a hub lifecycle context so synchronous alert dispatch cancels cleanly on shutdown.
	alertCtx       context.Context
	localMu        sync.Mutex
	mu             sync.RWMutex
	localNodeID    string
	localStreamErr error
	nodes          map[string]*nodeState
	subs           map[chan api.NodeTelemetrySnapshot]struct{}
	lastPruneAt    int64
}

// NewHub creates a telemetry Hub with the given per-node ring capacity (default 450).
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
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	latestItems := module.SliceItems(api.OpNodeShow, module.Node, func(s api.NodeTelemetrySnapshot) string { return s.NodeID })
	trafficItems := module.SliceItems(api.OpNodeShow, module.Node, func(t api.NodeTrafficMonthly) string { return t.NodeID })
	streamItems := module.StreamItems(api.OpNodeShow, module.Node, func(s api.NodeTelemetrySnapshot) string { return s.NodeID })
	seriesResource := module.Named(module.Node, func(p *api.NodeTelemetrySeriesParams) string { return p.NodeID })
	streamResource := module.Named(module.Node, func(p *api.NodeTelemetryStreamParams) string { return p.NodeID })
	topResource := module.Named(module.Node, func(p *api.NodeTelemetryTopParams) string { return p.NodeID })
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpNodeTelemetryLatest, Meta: auth, Effect: module.Read, Resource: kind, Fields: slices.Clone(AllFields), ListFilter: latestItems}, h.opLatest),
		module.Typed(module.OpDef{Op: api.OpNodeTelemetrySeries, Meta: auth, Effect: module.Read, Resource: seriesResource}, h.opSeries),
		module.Typed(module.OpDef{Op: api.OpNodeTelemetryTraffic, Meta: auth, Effect: module.Read, Resource: kind, ListFilter: trafficItems}, h.opTraffic),
		module.Typed(module.OpDef{Op: api.OpNodeTelemetryStream, Meta: auth, Effect: module.Read, Resource: streamResource, Fields: slices.Clone(AllFields), StreamFilter: streamItems}, h.opStream),
		module.Typed(module.OpDef{Op: api.OpNodeTelemetryTop, Meta: auth, Effect: module.Read, Resource: topResource}, h.opTop),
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

// Ingest decodes one raw JSON HostMetricsEnvelope from nodeID and updates state.
func (h *Hub) Ingest(_ context.Context, nodeID string, raw []byte) {
	if nodeID == "" || len(raw) == 0 {
		return
	}
	var env api.HostMetricsEnvelope
	if err := jsonstrict.Decode(raw, &env); err != nil || env.Kind == "" {
		return
	}
	env.NodeID = nodeID
	if env.TS == 0 {
		env.TS = h.nowTime().Unix()
	}
	h.IngestEnvelope(env)
}

// IngestEnvelope applies one typed HostMetricsEnvelope to node state and broadcasts
// updated live snapshots. Kind and payload JSON are strictly validated BEFORE
// advancing lastSeen or firing online recovery so malformed frames never
// fabricate a live/online node state.
func (h *Hub) IngestEnvelope(env api.HostMetricsEnvelope) {
	if env.NodeID == "" || env.Kind == "" || len(env.Data) == 0 || string(env.Data) == "null" {
		return
	}
	var (
		staticVal *api.NodeTelemetryStatic
		fastVal   *api.NodeTelemetryFast
		slowVal   *api.NodeTelemetrySlow
		capsVal   *api.NodeTelemetryCapabilities
	)
	switch env.Kind {
	case "static":
		var st api.NodeTelemetryStatic
		if err := jsonstrict.Decode(env.Data, &st); err != nil {
			return
		}
		staticVal = &st
	case "fast":
		var f api.NodeTelemetryFast
		if err := jsonstrict.Decode(env.Data, &f); err != nil {
			return
		}
		fastVal = &f
	case "slow":
		var s api.NodeTelemetrySlow
		if err := jsonstrict.Decode(env.Data, &s); err != nil {
			return
		}
		slowVal = &s
	case "cap":
		var caps api.NodeTelemetryCapabilities
		if err := jsonstrict.Decode(env.Data, &caps); err != nil {
			return
		}
		capsVal = &caps
	default:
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
	if env.NodeID == h.localNodeID || (h.localNodeID == "" && env.NodeID == LocalNodeID) {
		h.localStreamErr = nil
	}
	var onlineRecovered *AlertEvent
	if ns.alerts != nil {
		onlineRecovered = ns.alerts.onSample(env.NodeID, h.AlertPolicy)
	}

	ensureBucket := func() {
		if ns.curAcc == nil {
			ns.curAcc = newMinuteAccumulator(bucket)
		} else if bucket > ns.curAcc.bucketTS {
			ns.enqueueRollup(ns.curAcc.toRow(env.NodeID))
			ns.curAcc = newMinuteAccumulator(bucket)
		}
	}

	broadcast := true
	switch env.Kind {
	case "static":
		ns.static = staticVal
	case "fast":
		ns.fast = fastVal
		ns.ring.push(ns.fastToSeriesPoint(ts, fastVal))
		ensureBucket()
		if ns.curAcc.bucketTS == bucket {
			ns.curAcc.addFast(fastVal)
		}
		if fastVal.NetRxTotalBytes != nil && fastVal.NetTxTotalBytes != nil {
			ns.lastRxTot = fastVal.NetRxTotalBytes
			ns.lastTxTot = fastVal.NetTxTotalBytes
			ns.trafficDirty = true
		}
	case "slow":
		ns.slow = slowVal
		ensureBucket()
		if ns.curAcc.bucketTS == bucket {
			ns.curAcc.addSlow(slowVal)
		}
	case "cap":
		ns.caps = capsVal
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
	alertCtx := h.alertCtx
	h.mu.Unlock()
	if onlineRecovered != nil && h.Alert != nil {
		if alertCtx == nil {
			var cancel context.CancelFunc
			alertCtx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
		}
		h.Alert(alertCtx, *onlineRecovered)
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

func (h *Hub) rekeyStore(ctx context.Context, fromID, toID string) {
	if h.Store == nil || fromID == "" || toID == "" || fromID == toID {
		return
	}
	if err := h.Store.Write(ctx, func(r port.TelemetryRepo) error {
		return r.RekeyTelemetryNode(fromID, toID)
	}); err != nil && h.Log != nil {
		h.Log.Warn("telemetry rekey failed", "from", fromID, "to", toID, "err", err)
	}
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

// Series returns the in-memory raw ring points for nodeID.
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

func (h *Hub) opLatest(_ module.TypedCall[api.Empty]) (any, error) {
	latest := h.AllLatest()
	ids := make([]string, 0, len(latest))
	for id := range latest {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]api.NodeTelemetrySnapshot, 0, len(ids))
	for _, id := range ids {
		out = append(out, latest[id])
	}
	return out, nil
}

func (h *Hub) opSeries(c module.TypedCall[api.NodeTelemetrySeriesParams]) (any, error) {
	p := c.Params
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

func (h *Hub) opTraffic(c module.TypedCall[api.NodeTelemetryTrafficParams]) (any, error) {
	p := c.Params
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

func (h *Hub) opStream(c module.TypedCall[api.NodeTelemetryStreamParams]) (any, error) {
	p := c.Params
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
			return api.NodeTelemetrySnapshot{}, nil
		case snap, open := <-ch:
			if !open {
				return api.NodeTelemetrySnapshot{}, nil
			}
			if filterNode != "" && snap.NodeID != filterNode {
				continue
			}
			if err := c.Emit(snap); err != nil {
				return nil, err
			}
		}
	}
}

func (h *Hub) opTop(c module.TypedCall[api.NodeTelemetryTopParams]) (any, error) {
	p := c.Params
	if h.SampleTop == nil {
		return nil, fault.User(fault.Unsupported, "err.detail.unsupported", nil, "on-demand process diagnostics unavailable")
	}
	if p.NodeID != "" && c.NodeID != "" && p.NodeID != c.NodeID {
		return nil, fault.User(fault.Invalid, "err.detail.node.id_required", nil, "node_id %s does not match target node %s", p.NodeID, c.NodeID)
	}
	if p.NodeID != "" && c.NodeID == "" {
		localID := h.resolveQueryNodeID(LocalNodeID)
		if p.NodeID != LocalNodeID && p.NodeID != localID {
			return nil, fault.User(fault.Invalid, "err.detail.node.id_required", nil, "cannot sample remote node %s on local host", p.NodeID)
		}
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
