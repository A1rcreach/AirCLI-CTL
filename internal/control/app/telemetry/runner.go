package telemetry

import (
	"context"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Run ticks every 5s to evaluate alerts, persist dual-tier rollups and monthly
// traffic, prune expired buckets, and drives the local host metrics stream
// unless SkipLocalStream is set (spoke mode reuses its single tunnel stream).
// It waits for the local stream goroutine before returning so shutdown is clean.
func (h *Hub) Run(ctx context.Context) {
	h.mu.Lock()
	h.alertCtx = ctx
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.alertCtx = nil
		h.mu.Unlock()
	}()

	stepTicker := time.NewTicker(5 * time.Second)
	defer stepTicker.Stop()

	var wg sync.WaitGroup
	defer wg.Wait()

	if h.RunLocal != nil && !h.SkipLocalStream {
		interval := h.SampleInterval
		if interval <= 0 {
			interval = defaultSampleInterval
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := h.RunLocal(ctx, interval, func(raw []byte) error {
				nodeID := h.resolveLocalTarget(ctx)
				if nodeID == "" {
					return nil
				}
				h.Ingest(ctx, nodeID, raw)
				return nil
			}); err != nil && ctx.Err() == nil {
				h.mu.Lock()
				h.localStreamErr = err
				h.mu.Unlock()
				if h.Log != nil {
					h.Log.Warn("local telemetry stream exited", "err", err)
				}
			}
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
// hourly retention pruning pass. Ready rollups and dirty traffic counters are
// retained in memory if Store.Write fails so transient DB errors never drop data.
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

	var alerts []AlertEvent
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

		if ns.curAcc != nil && curBucket1m > ns.curAcc.bucketTS {
			ns.enqueueRollup(ns.curAcc.toRow(id))
			ns.curAcc = nil
		}
		if len(ns.readyRollups) > 0 {
			rollups = append(rollups, ns.readyRollups...)
		}
		if ns.trafficDirty && ns.lastRxTot != nil && ns.lastTxTot != nil {
			traffics = append(traffics, pendingTraffic{nodeID: id, rxTot: *ns.lastRxTot, txTot: *ns.lastTxTot})
		}
		if curBucket10m > 0 && ns.last10mBucket != curBucket10m {
			if ns.last10mBucket > 0 && curBucket10m > ns.last10mBucket {
				// Enqueue all completed 10m buckets (capped at 24h = 144 buckets against large clock jumps).
				start := ns.last10mBucket
				if minStart := curBucket10m - 144*600; start < minStart {
					start = minStart
				}
				for b := start; b < curBucket10m; b += 600 {
					ns.enqueue10mBucket(b)
				}
			}
			ns.last10mBucket = curBucket10m
		}
		for _, b := range ns.ready10mBuckets {
			aggs10m = append(aggs10m, pending10m{nodeID: id, bucket10m: b})
		}
	}
	if now > 0 && (h.lastPruneAt == 0 || now-h.lastPruneAt >= pruneEverySec) {
		h.lastPruneAt = now
		doPrune = true
	}
	h.mu.Unlock()

	if h.Alert != nil {
		for _, a := range alerts {
			h.Alert(ctx, a)
		}
	}
	if h.Store == nil || (len(rollups) == 0 && len(traffics) == 0 && len(aggs10m) == 0 && !doPrune) {
		return
	}
	var pruneMore bool
	err := h.Store.Write(ctx, func(r port.TelemetryRepo) error {
		pruneMore = false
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
			n, err := r.PruneRollup1m(now-retention1mSec, pruneBatchLimit)
			if err != nil {
				return err
			}
			if n >= pruneBatchLimit {
				pruneMore = true
			}
		}
		if doPrune && now > retention10mSec {
			n, err := r.PruneRollup10m(now-retention10mSec, pruneBatchLimit)
			if err != nil {
				return err
			}
			if n >= pruneBatchLimit {
				pruneMore = true
			}
		}
		return nil
	})
	if err != nil {
		// Retain unpersisted rollups and dirty traffic flags for the next Step retry.
		if h.Log != nil {
			h.Log.Warn("telemetry persist failed", "err", err)
		}
		if doPrune {
			h.mu.Lock()
			h.lastPruneAt = 0
			h.mu.Unlock()
		}
		return
	}
	if pruneMore {
		// More expired rows remain; continue draining on the next Step instead of waiting an hour.
		h.mu.Lock()
		h.lastPruneAt = 0
		h.mu.Unlock()
	}

	// Acknowledge only the exact rows/samples that committed successfully.
	flushedByNode := map[string]int64{}
	for _, r := range rollups {
		if r.BucketTS > flushedByNode[r.NodeID] {
			flushedByNode[r.NodeID] = r.BucketTS
		}
	}
	flushed10mByNode := map[string]int64{}
	for _, a := range aggs10m {
		if a.bucket10m > flushed10mByNode[a.nodeID] {
			flushed10mByNode[a.nodeID] = a.bucket10m
		}
	}
	flushedTraffic := make(map[string]pendingTraffic, len(traffics))
	for _, tr := range traffics {
		flushedTraffic[tr.nodeID] = tr
	}
	h.mu.Lock()
	for id, maxTS := range flushedByNode {
		ns, ok := h.nodes[id]
		if !ok || len(ns.readyRollups) == 0 {
			continue
		}
		kept := ns.readyRollups[:0]
		for _, r := range ns.readyRollups {
			if r.BucketTS > maxTS {
				kept = append(kept, r)
			}
		}
		if len(kept) == 0 {
			ns.readyRollups = nil
		} else {
			ns.readyRollups = kept
		}
	}
	for id, max10m := range flushed10mByNode {
		ns, ok := h.nodes[id]
		if !ok || len(ns.ready10mBuckets) == 0 {
			continue
		}
		kept := ns.ready10mBuckets[:0]
		for _, b := range ns.ready10mBuckets {
			if b > max10m {
				kept = append(kept, b)
			}
		}
		if len(kept) == 0 {
			ns.ready10mBuckets = nil
		} else {
			ns.ready10mBuckets = kept
		}
	}
	for id, tr := range flushedTraffic {
		ns, ok := h.nodes[id]
		if !ok || !ns.trafficDirty || ns.lastRxTot == nil || ns.lastTxTot == nil {
			continue
		}
		if *ns.lastRxTot == tr.rxTot && *ns.lastTxTot == tr.txTot {
			ns.trafficDirty = false
		}
	}
	h.mu.Unlock()
}
