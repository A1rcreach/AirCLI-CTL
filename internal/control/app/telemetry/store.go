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
		if dstNS.caps == nil {
			dstNS.caps = oldNS.caps
		}
		if dstNS.alerts == nil {
			dstNS.alerts = oldNS.alerts
		}
		if dstNS.curAcc == nil {
			dstNS.curAcc = oldNS.curAcc
		}
		if oldNS.lastSeen > dstNS.lastSeen {
			dstNS.lastSeen = oldNS.lastSeen
		}
		if dstNS.last10mBucket == 0 {
			dstNS.last10mBucket = oldNS.last10mBucket
		}
		if oldNS.trafficDirty && !dstNS.trafficDirty {
			dstNS.lastRxTot = oldNS.lastRxTot
			dstNS.lastTxTot = oldNS.lastTxTot
			dstNS.trafficDirty = true
		}
		for _, r := range oldNS.readyRollups {
			r.NodeID = toID
			dstNS.enqueueRollup(r)
		}
		for _, b := range oldNS.ready10mBuckets {
			dstNS.enqueue10mBucket(b)
		}
	}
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
