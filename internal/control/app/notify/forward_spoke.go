package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
)

// SpokeReporter is the minimal Hub transport used by SpokeLoop to push batches.
type SpokeReporter interface {
	NotifyReport(ctx context.Context, p api.NodeNotifyReportParams) (api.NodeNotifyReportResult, error)
}

type forwardPayload struct {
	Subject    string            `json:"subject,omitempty"`
	Title      dn.Text           `json:"title"`
	Body       dn.Text           `json:"body,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	OccurredAt int64             `json:"occurred_at"`
}

func (m *Module) allowSpokeTopicQuota(topic string, now int64) bool {
	m.quotaMu.Lock()
	defer m.quotaMu.Unlock()
	if m.topicQuota == nil {
		m.topicQuota = map[string][]int64{}
	}
	cutoff := now - dn.ForwardQuotaWindowSec
	ts := m.topicQuota[topic]
	keep := ts[:0]
	for _, t := range ts {
		if t > cutoff {
			keep = append(keep, t)
		}
	}
	if len(keep) >= dn.ForwardQuotaMaxPerWindow {
		m.topicQuota[topic] = keep
		return false
	}
	m.topicQuota[topic] = append(keep, now)
	return true
}

func (m *Module) ensureForwardMeta(tx Repo) (dn.ForwardMeta, error) {
	meta, ok, err := tx.ForwardMetaGet()
	if err != nil {
		return meta, err
	}
	if !ok || meta.SpokeEpoch == "" {
		meta = dn.ForwardMeta{
			SpokeEpoch:      m.newID(),
			OverflowByTopic: map[string]int64{},
			OverflowTopFP:   map[string]int64{},
		}
		if err := tx.ForwardMetaPut(meta); err != nil {
			return meta, err
		}
	}
	if meta.OverflowByTopic == nil {
		meta.OverflowByTopic = map[string]int64{}
	}
	if meta.OverflowTopFP == nil {
		meta.OverflowTopFP = map[string]int64{}
	}
	return meta, nil
}

func recordOverflow(meta *dn.ForwardMeta, topic, fp string, now int64) {
	meta.OverflowDropped++
	if topic != "" {
		meta.OverflowByTopic[topic]++
	}
	if fp != "" {
		meta.OverflowTopFP[fp]++
		trimTopMap(meta.OverflowTopFP, 5)
	}
	meta.OverflowLastAt = now
	meta.OverflowActive = true
	meta.OverflowResolveSeq = 0
	meta.NextStateSeq++
	meta.OverflowSeq = meta.NextStateSeq
}

func trimTopMap(m map[string]int64, maxLen int) {
	if len(m) <= maxLen {
		return
	}
	type kv struct {
		k string
		v int64
	}
	all := make([]kv, 0, len(m))
	for k, v := range m {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].v != all[j].v {
			return all[i].v > all[j].v
		}
		return all[i].k < all[j].k
	})
	clear(m)
	for i := 0; i < maxLen && i < len(all); i++ {
		m[all[i].k] = all[i].v
	}
}

// BufferForSpoke coalesces sig into the Spoke 3-table dual-layer outbox.
func (m *Module) BufferForSpoke(ctx context.Context, sig dn.AlertSignal) error {
	m.ensureInit()
	if err := sig.Validate(); err != nil {
		return nil
	}
	if dn.IsAntiLoopTopic(sig.Topic) || dn.IsSpokeReservedTopic(sig.Topic) || sig.Scope == "hub" {
		return nil
	}
	now := m.Env.Now().Unix()
	occ := sig.OccurredAt
	if occ <= 0 {
		occ = now
	}
	fp := sig.EffectiveFingerprint()
	state := sig.EffectiveState()

	payloadBytes, err := json.Marshal(forwardPayload{
		Subject:    sig.Subject,
		Title:      sig.Title,
		Body:       sig.Body,
		Labels:     sig.Labels,
		OccurredAt: occ,
	})
	if err != nil {
		return err
	}
	if len(payloadBytes) > dn.MaxReportItemBytes {
		return nil
	}

	return m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		meta, err := m.ensureForwardMeta(tx)
		if err != nil {
			return err
		}

		// 1. Fingerprinted state-coalescing path (notify_forward_active)
		if fp != "" {
			cur, exists, err := tx.ForwardActiveGet(fp)
			if err != nil {
				return err
			}

			if state == dn.StateResolved {
				if !exists {
					return nil
				}
				if cur.State == dn.StateResolved {
					return nil // duplicate resolve suppressed
				}
				// Unacked firing -> resolved coalescing
				if cur.AckedState == dn.AckNone {
					if dn.SeverityRank(cur.Severity) < dn.SeverityRank(dn.Error) {
						return tx.ForwardActiveDelete(fp) // absorb low-severity transient on edge
					}
					// error/critical: report as closed transient historical event
					meta.NextStateSeq++
					cur.State = dn.StateResolved
					cur.StateSeq = meta.NextStateSeq
					cur.LastResolvedAt = now
					cur.ResolvedAt = now
					cur.UpdatedAt = now
					if err := tx.ForwardActivePut(cur); err != nil {
						return err
					}
					return tx.ForwardMetaPut(meta)
				}
				// Previously acked firing -> normal resolve
				meta.NextStateSeq++
				cur.State = dn.StateResolved
				cur.StateSeq = meta.NextStateSeq
				cur.LastResolvedAt = now
				cur.ResolvedAt = now
				cur.UpdatedAt = now
				if err := tx.ForwardActivePut(cur); err != nil {
					return err
				}
				return tx.ForwardMetaPut(meta)
			}

			// Firing path
			if exists && cur.State == dn.StateFiring {
				// firing -> firing: increment repeat_count ONLY; do NOT allocate state_seq!
				cur.RepeatCount++
				cur.LastFiredAt = now
				cur.UpdatedAt = now
				cur.PayloadJSON = string(payloadBytes)
				return tx.ForwardActivePut(cur)
			}

			// State transition (new fingerprint or resolved -> firing): enforce per-topic quota
			if !m.allowSpokeTopicQuota(sig.Topic, now) {
				recordOverflow(&meta, sig.Topic, fp, now)
				return tx.ForwardMetaPut(meta)
			}

			if !exists {
				// Enforce active fingerprint cap (512) and total size cap (4 MiB)
				if err := m.ensureSpokeCapacityLocked(tx, &meta, true, int64(len(payloadBytes)+len(fp)), now); err != nil {
					return err
				}
				meta.NextStateSeq++
				rec := dn.ForwardActiveRecord{
					Fingerprint:  fp,
					State:        dn.StateFiring,
					AckedState:   dn.AckNone,
					StateSeq:     meta.NextStateSeq,
					Severity:     sig.Severity,
					Topic:        sig.Topic,
					Scope:        sig.Scope,
					RepeatCount:  1,
					FlapCount:    0,
					FirstFiredAt: now,
					LastFiredAt:  now,
					PayloadJSON:  string(payloadBytes),
					UpdatedAt:    now,
				}
				if err := tx.ForwardActivePut(rec); err != nil {
					return err
				}
				return tx.ForwardMetaPut(meta)
			}

			// resolved -> firing flap
			meta.NextStateSeq++
			cur.State = dn.StateFiring
			cur.StateSeq = meta.NextStateSeq
			cur.Severity = sig.Severity
			cur.FlapCount++
			cur.RepeatCount++
			cur.LastFiredAt = now
			cur.ResolvedAt = 0
			cur.PayloadJSON = string(payloadBytes)
			cur.UpdatedAt = now
			if err := tx.ForwardActivePut(cur); err != nil {
				return err
			}
			return tx.ForwardMetaPut(meta)
		}

		// 2. Fingerprint-less one-shot event path (notify_forward_events)
		if !m.allowSpokeTopicQuota(sig.Topic, now) {
			recordOverflow(&meta, sig.Topic, "", now)
			return tx.ForwardMetaPut(meta)
		}
		if err := m.ensureSpokeCapacityLocked(tx, &meta, false, int64(len(payloadBytes)), now); err != nil {
			return err
		}
		meta.NextEventSeq++
		if _, err := tx.ForwardEventInsert(dn.ForwardEventRecord{
			EventSeq:    meta.NextEventSeq,
			Severity:    sig.Severity,
			Topic:       sig.Topic,
			Scope:       sig.Scope,
			PayloadJSON: string(payloadBytes),
			CreatedAt:   now,
		}); err != nil {
			return err
		}
		return tx.ForwardMetaPut(meta)
	})
}

func (m *Module) ensureSpokeCapacityLocked(tx Repo, meta *dn.ForwardMeta, isActive bool, addBytes int64, now int64) error {
	for range 32 {
		actCount, actBytes, err := tx.ForwardActiveStats()
		if err != nil {
			return err
		}
		evCount, evBytes, err := tx.ForwardEventStats()
		if err != nil {
			return err
		}
		totalBytes := actBytes + evBytes + addBytes
		activeOver := isActive && actCount >= dn.MaxForwardActiveFingerprints
		eventOver := !isActive && (evCount >= dn.MaxForwardEvents || evBytes+addBytes > dn.MaxForwardEventsBytes)
		totalOver := totalBytes > dn.MaxForwardTotalBytes
		if !activeOver && !eventOver && !totalOver {
			return nil
		}
		// Eviction priority: events first (when eventOver or totalOver), then active.
		if eventOver || (totalOver && evCount > 0) {
			topic, ok, err := tx.ForwardEventEvictOne()
			if err != nil {
				return err
			}
			if ok {
				recordOverflow(meta, topic, "", now)
				continue
			}
		}
		if activeOver || totalOver {
			evFP, topic, ok, err := tx.ForwardActiveEvictOne()
			if err != nil {
				return err
			}
			if ok {
				recordOverflow(meta, topic, evFP, now)
				continue
			}
		}
		return nil
	}
	return nil
}

// overflowAlignment is the synthetic notify.spoke.overflow transition that still
// needs to be delivered to the Hub, if any.
type overflowAlignment struct {
	seq   int64
	state dn.SignalState
}

// pendingOverflowAlignment returns the synthetic overflow transition that the Hub
// has not yet acknowledged: a pending resolve (quiet period elapsed and
// OverflowResolveSeq allocated) or a pending firing. ok=false when nothing is
// outstanding. Pure read: never allocates a resolve seq.
func pendingOverflowAlignment(meta dn.ForwardMeta, now int64) (overflowAlignment, bool) {
	if !meta.OverflowActive {
		return overflowAlignment{}, false
	}
	if now-meta.OverflowLastAt >= dn.ForwardOverflowQuietSec {
		if meta.OverflowResolveSeq > 0 && meta.OverflowResolveSeq > meta.AckedStateSeq {
			return overflowAlignment{seq: meta.OverflowResolveSeq, state: dn.StateResolved}, true
		}
		return overflowAlignment{}, false
	}
	if meta.OverflowSeq > meta.AckedStateSeq {
		return overflowAlignment{seq: meta.OverflowSeq, state: dn.StateFiring}, true
	}
	return overflowAlignment{}, false
}

// prepareSnapshotOverflowAlignment is evaluated on the final snapshot page. The
// synthetic overflow lives only in notify_forward_meta (never in
// notify_forward_active), so a snapshot built from firing rows alone would let
// the Hub watermark jump past an unacknowledged overflow firing/resolve. When
// the quiet period elapsed but no resolve seq exists yet, one is allocated here
// so the resolve travels inside the snapshot itself. The meta row is persisted
// only when a seq was allocated.
func prepareSnapshotOverflowAlignment(meta *dn.ForwardMeta, now int64) (overflowAlignment, bool) {
	if meta.OverflowActive && meta.OverflowResolveSeq == 0 &&
		now-meta.OverflowLastAt >= dn.ForwardOverflowQuietSec {
		meta.NextStateSeq++
		meta.OverflowResolveSeq = meta.NextStateSeq
		return pendingOverflowAlignment(*meta, now)
	}
	return pendingOverflowAlignment(*meta, now)
}

// settleOverflowAfterAck clears OverflowActive once the Hub acknowledged the
// pending resolve seq.
func settleOverflowAfterAck(meta *dn.ForwardMeta) {
	if meta.OverflowActive && meta.OverflowResolveSeq > 0 && meta.AckedStateSeq >= meta.OverflowResolveSeq {
		meta.OverflowActive = false
		meta.OverflowResolveSeq = 0
	}
}

// FlushToHub pushes pending incremental state/event batches (or multi-page keyset
// snapshots on epoch mismatch) from Spoke to Hub.
func (m *Module) FlushToHub(ctx context.Context, reporter SpokeReporter) error {
	m.ensureInit()
	if reporter == nil {
		return nil
	}
	now := m.Env.Now().Unix()

	// Prune acked resolved rows older than 1h.
	_ = m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		_, err := tx.ForwardActivePruneResolved(now - dn.ForwardResolvedRetentionSec)
		return err
	})

	for range 16 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		req, hasWork, err := m.buildIncrementalBatch(ctx, now)
		if err != nil || !hasWork {
			return err
		}
		res, err := reporter.NotifyReport(ctx, req)
		if err != nil {
			return err
		}
		if res.RetryAfterMS > 0 {
			return nil
		}
		if res.SnapshotRequired {
			if err := m.runKeysetSnapshot(ctx, reporter, res.HubEpoch); err != nil {
				return err
			}
			continue
		}
		if err := m.applyIncrementalAck(ctx, res, now); err != nil {
			return err
		}
		if len(req.States)+len(req.Events) < dn.MaxReportBatchItems {
			return nil
		}
	}
	return nil
}

func (m *Module) buildIncrementalBatch(ctx context.Context, now int64) (api.NodeNotifyReportParams, bool, error) {
	var req api.NodeNotifyReportParams
	var hasWork bool
	err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		meta, ok, err := tx.ForwardMetaGet()
		if err != nil || !ok {
			return err
		}
		req.SpokeEpoch = meta.SpokeEpoch
		req.HubEpoch = meta.HubEpoch

		// Check if synthetic notify.spoke.overflow needs firing or 30m auto-resolve.
		// Keep OverflowActive=true until the Hub actually ACKs OverflowResolveSeq.
		var synthetic *api.NodeNotifyStateItem
		if meta.OverflowActive {
			if now-meta.OverflowLastAt >= dn.ForwardOverflowQuietSec {
				if meta.OverflowResolveSeq == 0 {
					meta.NextStateSeq++
					meta.OverflowResolveSeq = meta.NextStateSeq
					if err := tx.ForwardMetaPut(meta); err != nil {
						return err
					}
				}
				if meta.OverflowResolveSeq > meta.AckedStateSeq {
					synthetic = buildOverflowItem(meta, dn.StateResolved, meta.OverflowResolveSeq, now)
				}
			} else if meta.OverflowSeq > meta.AckedStateSeq {
				synthetic = buildOverflowItem(meta, dn.StateFiring, meta.OverflowSeq, now)
			}
		}

		states, err := tx.ForwardActiveListPending(meta.AckedStateSeq, dn.MaxReportBatchItems)
		if err != nil {
			return err
		}
		budget := dn.MaxReportBatchItems
		byteBudget := dn.MaxReportBatchBytes - 4096
		if synthetic != nil {
			req.States = append(req.States, *synthetic)
			budget--
			byteBudget -= 1024
		}
		for _, r := range states {
			if budget <= 0 || byteBudget <= 0 {
				break
			}
			item := activeToWire(r)
			sz := len(r.PayloadJSON) + len(r.Fingerprint) + 256
			if sz > byteBudget && len(req.States) > 0 {
				break
			}
			req.States = append(req.States, item)
			budget--
			byteBudget -= sz
		}
		if budget > 0 && byteBudget > 0 {
			events, err := tx.ForwardEventListPending(meta.AckedEventSeq, budget)
			if err != nil {
				return err
			}
			for _, ev := range events {
				if budget <= 0 || byteBudget <= 0 {
					break
				}
				sz := len(ev.PayloadJSON) + 256
				if sz > byteBudget && len(req.States)+len(req.Events) > 0 {
					break
				}
				req.Events = append(req.Events, eventToWire(ev))
				budget--
				byteBudget -= sz
			}
		}
		pendingStates, pendingEvents, _ := tx.ForwardPendingCounts(meta.AckedStateSeq, meta.AckedEventSeq)
		totalPending := pendingStates + pendingEvents
		if synthetic != nil {
			totalPending++
		}
		sentInBatch := int64(len(req.States) + len(req.Events))
		if totalPending > sentInBatch {
			req.LagEstimate = totalPending - sentInBatch
		}
		hasWork = len(req.States) > 0 || len(req.Events) > 0
		return nil
	})
	return req, hasWork, err
}

func (m *Module) runKeysetSnapshot(ctx context.Context, reporter SpokeReporter, hubEpoch string) error {
	now := m.Env.Now().Unix()
	snapshotID := m.newID()
	var spokeEpoch string
	if err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		meta, err := m.ensureForwardMeta(tx)
		if err != nil {
			return err
		}
		// Do NOT persist meta.HubEpoch yet; only commit it once the final snapshot page succeeds.
		spokeEpoch = meta.SpokeEpoch
		return nil
	}); err != nil {
		return err
	}

	afterFP := ""
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var carried overflowAlignment
		var carriedOK bool
		var carriedItem *api.NodeNotifyStateItem
		var page []dn.ForwardActiveRecord
		if err := m.Store.Read(ctx, func(tx Repo) error {
			var err error
			page, err = tx.ForwardActiveListSnapshot(afterFP, dn.MaxReportBatchItems)
			return err
		}); err != nil {
			return err
		}
		done := len(page) < dn.MaxReportBatchItems
		if done {
			// Final page doubles as the overflow state-alignment carrier: it holds at
			// most MaxReportBatchItems-1 rows, so one synthetic item always fits
			// within the 100-item batch limit and no wire field changes.
			if err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
				meta, err := m.ensureForwardMeta(tx)
				if err != nil {
					return err
				}
				before := meta.OverflowResolveSeq
				carried, carriedOK = prepareSnapshotOverflowAlignment(&meta, now)
				if carriedOK {
					carriedItem = buildOverflowItem(meta, carried.state, carried.seq, now)
				}
				if meta.OverflowResolveSeq != before {
					return tx.ForwardMetaPut(meta)
				}
				return nil
			}); err != nil {
				return err
			}
		}
		req := api.NodeNotifyReportParams{
			SpokeEpoch:   spokeEpoch,
			HubEpoch:     hubEpoch,
			SnapshotID:   snapshotID,
			SnapshotDone: done,
			IsSnapshot:   true,
			States:       make([]api.NodeNotifyStateItem, 0, len(page)),
		}
		for _, r := range page {
			req.States = append(req.States, activeToWire(r))
			afterFP = r.Fingerprint
		}
		if carriedItem != nil {
			req.States = append(req.States, *carriedItem)
		}
		res, err := reporter.NotifyReport(ctx, req)
		if err != nil {
			return err
		}
		if res.RetryAfterMS > 0 {
			return nil
		}
		if done {
			// Mark acked_state='firing' on snapshot rows & advance cursors to current watermark.
			return m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
				meta, err := m.ensureForwardMeta(tx)
				if err != nil {
					return err
				}
				meta.HubEpoch = res.HubEpoch
				watermark := res.AckedStateSeq
				// Never acknowledge past a synthetic overflow transition that the Hub
				// did not receive in this snapshot (e.g. overflow changed mid-snapshot).
				// Such transitions keep state_seq > AckedStateSeq and are re-sent by
				// the incremental path; the Hub applies overflow items regardless of
				// its watermark (see HandleSpokeReport).
				if pend, ok := pendingOverflowAlignment(meta, now); ok &&
					!(carriedOK && carried == pend) && watermark >= pend.seq {
					watermark = pend.seq - 1
				}
				if watermark > meta.AckedStateSeq {
					meta.AckedStateSeq = watermark
				}
				if err := tx.ForwardActiveAck(meta.AckedStateSeq, nil, now); err != nil {
					return err
				}
				settleOverflowAfterAck(&meta)
				return tx.ForwardMetaPut(meta)
			})
		}
	}
}

func (m *Module) applyIncrementalAck(ctx context.Context, res api.NodeNotifyReportResult, now int64) error {
	rejectedStates := map[int64]bool{}
	var rejectedEvents []int64
	for _, rej := range res.RejectedSeqs {
		switch rej.Stream {
		case "state":
			rejectedStates[rej.Seq] = true
		case "event":
			rejectedEvents = append(rejectedEvents, rej.Seq)
		}
	}
	return m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		meta, err := m.ensureForwardMeta(tx)
		if err != nil {
			return err
		}
		if res.HubEpoch != "" {
			meta.HubEpoch = res.HubEpoch
		}
		if res.AckedStateSeq > meta.AckedStateSeq {
			meta.AckedStateSeq = res.AckedStateSeq
			if err := tx.ForwardActiveAck(meta.AckedStateSeq, rejectedStates, now); err != nil {
				return err
			}
		}
		settleOverflowAfterAck(&meta)
		if res.AckedEventSeq > meta.AckedEventSeq {
			meta.AckedEventSeq = res.AckedEventSeq
			if err := tx.ForwardEventDeleteUpTo(meta.AckedEventSeq); err != nil {
				return err
			}
		}
		if len(rejectedEvents) > 0 {
			if err := tx.ForwardEventDeleteSeqs(rejectedEvents); err != nil {
				return err
			}
		}
		return tx.ForwardMetaPut(meta)
	})
}

// OnSpokeLeave wipes all 3 Spoke forward tables when leaving a Hub.
func (m *Module) OnSpokeLeave(ctx context.Context) error {
	return m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		return tx.ForwardWipeAll()
	})
}

func activeToWire(r dn.ForwardActiveRecord) api.NodeNotifyStateItem {
	var p forwardPayload
	_ = json.Unmarshal([]byte(r.PayloadJSON), &p)
	transient := r.State == dn.StateResolved && r.AckedState == dn.AckNone
	return api.NodeNotifyStateItem{
		Seq:            r.StateSeq,
		Fingerprint:    r.Fingerprint,
		Topic:          r.Topic,
		Scope:          r.Scope,
		Severity:       string(r.Severity),
		State:          string(r.State),
		Transient:      transient,
		RepeatCount:    r.RepeatCount,
		FlapCount:      r.FlapCount,
		FirstFiredAt:   r.FirstFiredAt,
		LastFiredAt:    r.LastFiredAt,
		LastResolvedAt: r.LastResolvedAt,
		Subject:        p.Subject,
		Title:          api.Text(p.Title),
		Body:           api.Text(p.Body),
		Labels:         p.Labels,
		OccurredAt:     p.OccurredAt,
	}
}

func eventToWire(r dn.ForwardEventRecord) api.NodeNotifyEventItem {
	var p forwardPayload
	_ = json.Unmarshal([]byte(r.PayloadJSON), &p)
	return api.NodeNotifyEventItem{
		Seq:        r.EventSeq,
		Topic:      r.Topic,
		Scope:      r.Scope,
		Severity:   string(r.Severity),
		Subject:    p.Subject,
		Title:      api.Text(p.Title),
		Body:       api.Text(p.Body),
		Labels:     p.Labels,
		OccurredAt: p.OccurredAt,
	}
}

func buildOverflowItem(meta dn.ForwardMeta, state dn.SignalState, seq int64, now int64) *api.NodeNotifyStateItem {
	byTopic, _ := json.Marshal(meta.OverflowByTopic)
	topFP, _ := json.Marshal(meta.OverflowTopFP)
	return &api.NodeNotifyStateItem{
		Seq:         seq,
		Fingerprint: "notify.spoke.overflow",
		Topic:       "notify.spoke.overflow",
		Severity:    string(dn.Critical),
		State:       string(state),
		Subject:     "spoke-outbox",
		Title:       api.T("notify.spoke.overflow.title", "dropped", fmt.Sprint(meta.OverflowDropped)),
		Body:        api.T("notify.spoke.overflow.body", "dropped", fmt.Sprint(meta.OverflowDropped), "topics", string(byTopic), "top", string(topFP)),
		OccurredAt:  now,
	}
}
