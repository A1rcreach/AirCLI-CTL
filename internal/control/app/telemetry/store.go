package telemetry

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

const (
	maxPendingRollups    = 2880 // 48h of 1m buckets, matching retention1mSec
	maxPending10mBuckets = 144  // 24h of 10m buckets
)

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
	nodeID          string
	ring            *seriesRing
	static          *api.NodeTelemetryStatic
	fast            *api.NodeTelemetryFast
	slow            *api.NodeTelemetrySlow
	caps            *api.NodeTelemetryCapabilities
	lastSeen        int64
	alerts          *nodeAlertMachine
	curAcc          *minuteAccumulator
	readyRollups    []port.TelemetryRollupRow
	ready10mBuckets []int64
	last10mBucket   int64
	lastRxTot       *uint64
	lastTxTot       *uint64
	trafficDirty    bool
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

func (ns *nodeState) fastToSeriesPoint(ts int64, f *api.NodeTelemetryFast) api.TelemetrySeriesPoint {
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

// rekeyNodeState is the single pure merge primitive that migrates all fields
// of src into dst under node ID toID. When dst is nil, a fresh nodeState is
// created so both dst-absent and dst-present rekeys run the exact same logic
// (guaranteeing readyRollups[i].NodeID and every other field stay in sync).
func rekeyNodeState(src, dst *nodeState, toID string, ringCap int) *nodeState {
	if dst == nil {
		if ringCap <= 0 {
			ringCap = defaultRingCapacity
		}
		dst = &nodeState{
			nodeID: toID,
			ring:   newSeriesRing(ringCap),
		}
	} else {
		dst.nodeID = toID
		if dst.ring == nil {
			if ringCap <= 0 {
				ringCap = defaultRingCapacity
			}
			dst.ring = newSeriesRing(ringCap)
		}
	}
	if src == nil {
		return dst
	}
	if src.ring != nil {
		for _, p := range src.ring.all() {
			dst.ring.push(p)
		}
	}
	if dst.static == nil {
		dst.static = src.static
	}
	if dst.fast == nil {
		dst.fast = src.fast
	}
	if dst.slow == nil {
		dst.slow = src.slow
	}
	if dst.caps == nil {
		dst.caps = src.caps
	}
	if dst.alerts == nil {
		dst.alerts = src.alerts
	}
	if dst.curAcc == nil {
		dst.curAcc = src.curAcc
	}
	if src.lastSeen > dst.lastSeen {
		dst.lastSeen = src.lastSeen
	}
	if dst.last10mBucket == 0 {
		dst.last10mBucket = src.last10mBucket
	}
	if src.trafficDirty && !dst.trafficDirty {
		dst.lastRxTot = src.lastRxTot
		dst.lastTxTot = src.lastTxTot
		dst.trafficDirty = true
	} else {
		if dst.lastRxTot == nil {
			dst.lastRxTot = src.lastRxTot
		}
		if dst.lastTxTot == nil {
			dst.lastTxTot = src.lastTxTot
		}
	}
	for _, r := range src.readyRollups {
		r.NodeID = toID
		dst.enqueueRollup(r)
	}
	for _, b := range src.ready10mBuckets {
		dst.enqueue10mBucket(b)
	}
	return dst
}

// rekeyMemoryLocked merges all live state from fromID into toID without
// dropping capabilities, alert state, in-flight accumulators, or dirty traffic.
func (h *Hub) rekeyMemoryLocked(fromID, toID string) {
	if fromID == "" || toID == "" || fromID == toID {
		return
	}
	oldNS, ok := h.nodes[fromID]
	if !ok {
		return
	}
	h.nodes[toID] = rekeyNodeState(oldNS, h.nodes[toID], toID, h.capacity)
	delete(h.nodes, fromID)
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

func (ns *nodeState) enqueueRollup(row port.TelemetryRollupRow) {
	ns.readyRollups = append(ns.readyRollups, row)
	if len(ns.readyRollups) > maxPendingRollups {
		drop := len(ns.readyRollups) - maxPendingRollups
		copy(ns.readyRollups, ns.readyRollups[drop:])
		clear(ns.readyRollups[maxPendingRollups:])
		ns.readyRollups = ns.readyRollups[:maxPendingRollups]
	}
}

func (ns *nodeState) enqueue10mBucket(bucket10m int64) {
	for _, existing := range ns.ready10mBuckets {
		if existing == bucket10m {
			return
		}
	}
	ns.ready10mBuckets = append(ns.ready10mBuckets, bucket10m)
	if len(ns.ready10mBuckets) > maxPending10mBuckets {
		drop := len(ns.ready10mBuckets) - maxPending10mBuckets
		copy(ns.ready10mBuckets, ns.ready10mBuckets[drop:])
		ns.ready10mBuckets = ns.ready10mBuckets[:maxPending10mBuckets]
	}
}
