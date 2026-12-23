package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

const metaHubEpochKey = "notify_hub_epoch"

// HandleSpokeReport processes a node.session.notify.report batch on the Hub.
// p.NodeID MUST already be overwritten by SessionCall from the mTLS leaf CN.
func (m *Module) HandleSpokeReport(ctx context.Context, p api.NodeNotifyReportParams) (api.NodeNotifyReportResult, error) {
	m.ensureInit()
	if p.NodeID == "" {
		return api.NodeNotifyReportResult{}, fault.New(fault.Denied, "node identity required")
	}
	if p.SpokeEpoch == "" {
		return api.NodeNotifyReportResult{}, fault.New(fault.Invalid, "spoke_epoch is required")
	}
	if len(p.States)+len(p.Events) > dn.MaxReportBatchItems {
		return api.NodeNotifyReportResult{}, fault.New(fault.Invalid, "batch exceeds max 100 items")
	}
	if p.Overflow != nil && (p.Overflow.Seq <= 0 || p.Overflow.Dropped < 0) {
		return api.NodeNotifyReportResult{}, fault.New(fault.Invalid, "invalid overflow state")
	}
	if raw, err := json.Marshal(p); err == nil && len(raw) > dn.MaxReportBatchBytes {
		return api.NodeNotifyReportResult{}, fault.New(fault.Invalid, "batch exceeds max 256 KiB")
	}

	nowTime := m.Env.Now()
	now := nowTime.Unix()
	if !m.spokeLimiter.Allow(p.NodeID, nowTime) || !m.spokeGlobalLimiter.Allow("global", nowTime) {
		return api.NodeNotifyReportResult{RetryAfterMS: 1000}, nil
	}

	var res api.NodeNotifyReportResult
	var enqueuedOutbound bool
	var abuseCount int

	err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		// 1. Ensure Hub epoch exists in meta table.
		hubEpoch, ok, err := tx.MetaGet(metaHubEpochKey)
		if err != nil {
			return err
		}
		if !ok || hubEpoch == "" {
			hubEpoch = m.newID()
			if err := tx.MetaSet(metaHubEpochKey, hubEpoch); err != nil {
				return err
			}
		}
		res.HubEpoch = hubEpoch

		// 2. Atomic check against node.revoke inside the SAME write tx!
		status, nodeLabels, exists, err := tx.NodeAuthInfo(p.NodeID)
		if err != nil {
			return err
		}
		if !exists {
			return fault.New(fault.NotFound, "node %s not found", p.NodeID)
		}
		if status == "revoked" {
			return fault.New(fault.Denied, "node %s is revoked", p.NodeID)
		}

		cur, curExists, err := tx.NodeCursorGet(p.NodeID)
		if err != nil {
			return err
		}
		if !curExists {
			cur = dn.NodeCursorRecord{NodeID: p.NodeID, SpokeEpoch: p.SpokeEpoch}
		}

		// 3. Hub epoch mismatch -> require full snapshot.
		if p.HubEpoch != hubEpoch {
			cur.SnapshotInProgress = true
			cur.UpdatedAt = now
			res.SnapshotRequired = true
			return tx.NodeCursorPut(cur)
		}

		// 4. Spoke epoch changed (Spoke DB reset/rollback) -> resolve old signals, reset cursor, require snapshot.
		if curExists && cur.SpokeEpoch != "" && cur.SpokeEpoch != p.SpokeEpoch {
			if _, err := tx.ResolveNodeSignals(p.NodeID, now); err != nil {
				return err
			}
			cur.SpokeEpoch = p.SpokeEpoch
			cur.LastStateSeq = 0
			cur.LastEventSeq = 0
			cur.LastOverflowSeq = 0
			cur.LastSnapshotID = ""
			cur.SnapshotInProgress = true
			cur.OverflowActive = false
			cur.UpdatedAt = now
			res.SnapshotRequired = true
			return tx.NodeCursorPut(cur)
		}
		cur.SpokeEpoch = p.SpokeEpoch

		// 4b. Never accept incremental batches while a snapshot is still incomplete.
		if cur.SnapshotInProgress && !p.IsSnapshot {
			res.SnapshotRequired = true
			return nil
		}

		maxStateSeq := cur.LastStateSeq
		maxEventSeq := cur.LastEventSeq

		// 5. Process fingerprinted state items.
		for _, it := range p.States {
			if !p.IsSnapshot && it.Seq <= cur.LastStateSeq {
				continue // duplicate seq
			}
			if reason := validateSpokeStateItem(it); reason != "" {
				res.RejectedSeqs = append(res.RejectedSeqs, api.NodeNotifyRejected{Seq: it.Seq, Stream: "state", Reason: reason})
				if it.Seq > maxStateSeq {
					maxStateSeq = it.Seq
				}
				if reason == "forbidden scope or reserved topic" {
					abuseCount++
				}
				continue
			}

			m.recordSignalMetric(dn.OriginSpoke)
			prefixedFP := "spoke:" + p.NodeID + ":" + it.Fingerprint
			eventKey := fmt.Sprintf("spoke:%s:%s:%d:state", p.NodeID, p.SpokeEpoch, it.Seq)
			if p.IsSnapshot {
				eventKey = fmt.Sprintf("spoke:%s:%s:snap:%s:%s", p.NodeID, p.SpokeEpoch, p.SnapshotID, it.Fingerprint)
			}

			// Authoritative Hub labels overwrite untrusted Spoke node labels.
			labels := map[string]string{}
			maps.Copy(labels, it.Labels)
			maps.Copy(labels, nodeLabels)
			labels["node_id"] = p.NodeID
			labels["topic"] = it.Topic
			labels["severity"] = it.Severity

			occ := it.OccurredAt
			if occ <= 0 {
				occ = now
			}
			sev := dn.Severity(it.Severity)
			groupKey := prefixedFP

			if it.State == string(dn.StateResolved) {
				if it.Transient {
					// Unacked error/critical resolved on edge: store closed historical record, NO outbound alert.
					_, _, err := tx.UpsertSignal(dn.SignalRecord{
						ID:             m.newID(),
						Origin:         dn.OriginSpoke,
						NodeID:         p.NodeID,
						Topic:          it.Topic,
						Severity:       sev,
						State:          dn.StateResolved,
						Fingerprint:    prefixedFP,
						DedupeKey:      prefixedFP,
						Subject:        it.Subject,
						Title:          dn.Text(it.Title),
						Body:           dn.Text(it.Body),
						Labels:         labels,
						OccurredAt:     occ,
						ReceivedAt:     now,
						ResolvedAt:     now,
						RepeatCount:    max(it.RepeatCount, 1),
						FlapCount:      it.FlapCount,
						SpokeEpoch:     p.SpokeEpoch,
						FirstFiredAt:   it.FirstFiredAt,
						LastResolvedAt: it.LastResolvedAt,
					})
					if err != nil {
						return err
					}
					_, _, err = tx.UpsertNotification(dn.Notification{
						Draft: dn.Draft{
							NodeID:    p.NodeID,
							Topic:     it.Topic,
							Severity:  sev,
							Subject:   it.Subject,
							Title:     dn.Text(it.Title),
							Body:      dn.Text(it.Body),
							Audience:  dn.Audience{Kind: dn.Admins},
							DedupeKey: prefixedFP,
						},
						CreatedAt: now,
						LastAt:    now,
						EventKey:  eventKey,
					})
					if err != nil {
						return err
					}
					_, _ = tx.ResolveNotifications(prefixedFP, now)
				} else {
					_, _ = tx.ResolveNotifications(prefixedFP, now)
					if rec, changed, err := tx.ResolveSignalByFingerprint(prefixedFP, now); err != nil {
						return err
					} else if changed {
						_, _ = tx.CancelUnsentSignalDeliveries(rec.ID, groupKey, "resolved before initial delivery", now)
					}
				}
			} else {
				// Firing state
				_, status, err := tx.UpsertNotification(dn.Notification{
					Draft: dn.Draft{
						NodeID:    p.NodeID,
						Topic:     it.Topic,
						Severity:  sev,
						Subject:   it.Subject,
						Title:     dn.Text(it.Title),
						Body:      dn.Text(it.Body),
						Audience:  dn.Audience{Kind: dn.Admins},
						DedupeKey: prefixedFP,
					},
					CreatedAt: now,
					LastAt:    now,
					EventKey:  eventKey,
				})
				if err != nil {
					return err
				}
				if status != port.NotifyReplay {
					nodeActive, globalActive, err := tx.CountActiveSignals(p.NodeID)
					if err != nil {
						return err
					}
					if globalActive < MaxActiveSignalsGlobal && nodeActive < MaxActiveSignalsPerNode {
						rec, becameActive, err := tx.UpsertSignal(dn.SignalRecord{
							ID:           m.newID(),
							Origin:       dn.OriginSpoke,
							NodeID:       p.NodeID,
							Topic:        it.Topic,
							Severity:     sev,
							State:        dn.StateFiring,
							Fingerprint:  prefixedFP,
							DedupeKey:    prefixedFP,
							Subject:      it.Subject,
							Title:        dn.Text(it.Title),
							Body:         dn.Text(it.Body),
							Labels:       labels,
							OccurredAt:   occ,
							ReceivedAt:   now,
							RepeatCount:  max(it.RepeatCount, 1),
							FlapCount:    it.FlapCount,
							SpokeEpoch:   p.SpokeEpoch,
							FirstFiredAt: it.FirstFiredAt,
						})
						if err != nil {
							return err
						}
						if status == port.NotifyInserted || becameActive {
							ids, err := m.routeAndEnqueueLocked(tx, rec, groupKey, now)
							if err != nil {
								return err
							}
							if len(ids) > 0 {
								enqueuedOutbound = true
							}
						}
					}
				}
			}

			if it.Seq > maxStateSeq {
				maxStateSeq = it.Seq
			}
		}

		// 6. Process fingerprint-less one-shot events.
		for _, ev := range p.Events {
			if ev.Seq <= cur.LastEventSeq {
				continue
			}
			if reason := validateSpokeEventItem(ev); reason != "" {
				res.RejectedSeqs = append(res.RejectedSeqs, api.NodeNotifyRejected{Seq: ev.Seq, Stream: "event", Reason: reason})
				if ev.Seq > maxEventSeq {
					maxEventSeq = ev.Seq
				}
				if reason == "forbidden scope or reserved topic" {
					abuseCount++
				}
				continue
			}
			m.recordSignalMetric(dn.OriginSpoke)
			eventKey := fmt.Sprintf("spoke:%s:%s:%d:event", p.NodeID, p.SpokeEpoch, ev.Seq)
			labels := map[string]string{}
			maps.Copy(labels, ev.Labels)
			maps.Copy(labels, nodeLabels)
			labels["node_id"] = p.NodeID
			labels["topic"] = ev.Topic
			labels["severity"] = ev.Severity
			occ := ev.OccurredAt
			if occ <= 0 {
				occ = now
			}
			sev := dn.Severity(ev.Severity)

			_, status, err := tx.UpsertNotification(dn.Notification{
				Draft: dn.Draft{
					NodeID:   p.NodeID,
					Topic:    ev.Topic,
					Severity: sev,
					Subject:  ev.Subject,
					Title:    dn.Text(ev.Title),
					Body:     dn.Text(ev.Body),
					Audience: dn.Audience{Kind: dn.Admins},
				},
				CreatedAt: now,
				LastAt:    now,
				EventKey:  eventKey,
			})
			if err != nil {
				return err
			}
			if status == port.NotifyInserted {
				rec, _, err := tx.UpsertSignal(dn.SignalRecord{
					ID:         m.newID(),
					Origin:     dn.OriginSpoke,
					NodeID:     p.NodeID,
					Topic:      ev.Topic,
					Severity:   sev,
					State:      dn.StateFiring,
					Subject:    ev.Subject,
					Title:      dn.Text(ev.Title),
					Body:       dn.Text(ev.Body),
					Labels:     labels,
					OccurredAt: occ,
					ReceivedAt: now,
					SpokeEpoch: p.SpokeEpoch,
				})
				if err != nil {
					return err
				}
				ids, err := m.routeAndEnqueueLocked(tx, rec, ev.Topic+":"+p.NodeID, now)
				if err != nil {
					return err
				}
				if len(ids) > 0 {
					enqueuedOutbound = true
				}
			}
			if ev.Seq > maxEventSeq {
				maxEventSeq = ev.Seq
			}
		}

		// 6b. Process orthogonal Spoke outbox overflow level state.
		if p.Overflow != nil && p.Overflow.Seq > cur.LastOverflowSeq {
			ovfEnq, err := m.applySpokeOverflowLocked(tx, p, nodeLabels, now)
			if err != nil {
				return err
			}
			if ovfEnq {
				enqueuedOutbound = true
			}
			cur.LastOverflowSeq = p.Overflow.Seq
			cur.OverflowActive = p.Overflow.Active
		}

		// 7. Persist updated cursor.
		cur.LastStateSeq = maxStateSeq
		cur.LastEventSeq = maxEventSeq
		cur.LagEstimate = p.LagEstimate
		if p.IsSnapshot {
			cur.LastSnapshotID = p.SnapshotID
			cur.SnapshotInProgress = !p.SnapshotDone
		}
		cur.UpdatedAt = now
		res.AckedStateSeq = cur.LastStateSeq
		res.AckedEventSeq = cur.LastEventSeq
		res.AckedOverflowSeq = cur.LastOverflowSeq
		return tx.NodeCursorPut(cur)
	})
	if err != nil {
		return res, err
	}

	if abuseCount > 0 {
		m.recordSpokeAbuse(ctx, p.NodeID, abuseCount)
	}
	if enqueuedOutbound && m.GroupWait <= 0 {
		m.wakeWorker()
	}
	return res, nil
}

func (m *Module) recordSpokeAbuse(ctx context.Context, nodeID string, delta int) {
	m.abuseMu.Lock()
	if m.spokeAbuse == nil {
		m.spokeAbuse = map[string]int{}
	}
	m.spokeAbuse[nodeID] += delta
	total := m.spokeAbuse[nodeID]
	m.abuseMu.Unlock()
	if total >= 3 {
		// Anti-loop inbox-only alert.
		_ = m.Emit(ctx, dn.AlertSignal{
			Origin:    dn.OriginSystem,
			NodeID:    nodeID,
			Topic:     "notify.spoke.abuse",
			Severity:  dn.Warn,
			State:     dn.StateFiring,
			Subject:   nodeID,
			DedupeKey: "notify.spoke.abuse:" + nodeID,
			Title:     dn.T("notify.spoke.abuse.title", "node", nodeID),
			Body:      dn.T("notify.spoke.abuse.body", "node", nodeID, "count", fmt.Sprint(total)),
			Audience:  dn.Audience{Kind: dn.Admins},
		})
	}
}

// OnNodeRevoked resolves all firing signals from nodeID and deletes its cursor.
func (m *Module) OnNodeRevoked(ctx context.Context, nodeID string) error {
	now := m.Env.Now().Unix()
	return m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		if _, err := tx.ResolveNodeSignals(nodeID, now); err != nil {
			return err
		}
		return tx.NodeCursorDelete(nodeID)
	})
}

func validateSpokeStateItem(it api.NodeNotifyStateItem) string {
	if it.Fingerprint == "" {
		return "missing fingerprint"
	}
	if it.Scope == "hub" || dn.IsSpokeReservedTopic(it.Topic) {
		return "forbidden scope or reserved topic"
	}
	if it.State != string(dn.StateFiring) && it.State != string(dn.StateResolved) {
		return "invalid state"
	}
	if it.State == string(dn.StateFiring) {
		d := dn.Draft{
			Topic:    it.Topic,
			Severity: dn.Severity(it.Severity),
			Subject:  it.Subject,
			Title:    dn.Text(it.Title),
			Body:     dn.Text(it.Body),
			Audience: dn.Audience{Kind: dn.Admins},
		}
		if err := d.Validate(); err != nil {
			return err.Error()
		}
	}
	if raw, err := json.Marshal(it); err == nil && len(raw) > dn.MaxReportItemBytes {
		return "item exceeds 8 KiB"
	}
	return ""
}

func validateSpokeEventItem(ev api.NodeNotifyEventItem) string {
	if ev.Scope == "hub" || dn.IsSpokeReservedTopic(ev.Topic) {
		return "forbidden scope or reserved topic"
	}
	d := dn.Draft{
		Topic:    ev.Topic,
		Severity: dn.Severity(ev.Severity),
		Subject:  ev.Subject,
		Title:    dn.Text(ev.Title),
		Body:     dn.Text(ev.Body),
		Audience: dn.Audience{Kind: dn.Admins},
	}
	if err := d.Validate(); err != nil {
		return err.Error()
	}
	if raw, err := json.Marshal(ev); err == nil && len(raw) > dn.MaxReportItemBytes {
		return "item exceeds 8 KiB"
	}
	return ""
}

func (m *Module) applySpokeOverflowLocked(tx Repo, p api.NodeNotifyReportParams, nodeLabels map[string]string, now int64) (bool, error) {
	ov := p.Overflow
	const topic = "notify.spoke.overflow"
	prefixedFP := "spoke:" + p.NodeID + ":" + topic
	// Group overflow signals by topic across all spokes to prevent alert storms.
	const groupKey = topic

	if !ov.Active {
		_, _ = tx.ResolveNotifications(prefixedFP, now)
		if rec, changed, err := tx.ResolveSignalByFingerprint(prefixedFP, now); err != nil {
			return false, err
		} else if changed {
			_, _ = tx.CancelUnsentSignalDeliveries(rec.ID, groupKey, "resolved before initial delivery", now)
		}
		return false, nil
	}

	m.recordSignalMetric(dn.OriginSpoke)
	byTopicMap := ov.ByTopic
	if byTopicMap == nil {
		byTopicMap = map[string]int64{}
	}
	topFPMap := ov.TopFP
	if topFPMap == nil {
		topFPMap = map[string]int64{}
	}
	byTopic, _ := json.Marshal(byTopicMap)
	topFP, _ := json.Marshal(topFPMap)

	title := dn.T("notify.spoke.overflow.title", "dropped", fmt.Sprint(ov.Dropped))
	body := dn.T("notify.spoke.overflow.body", "dropped", fmt.Sprint(ov.Dropped), "topics", string(byTopic), "top", string(topFP))
	eventKey := fmt.Sprintf("spoke:%s:%s:%d:overflow", p.NodeID, p.SpokeEpoch, ov.Seq)

	labels := map[string]string{}
	maps.Copy(labels, nodeLabels)
	labels["node_id"] = p.NodeID
	labels["topic"] = topic
	labels["severity"] = string(dn.Critical)

	occ := ov.LastAt
	if occ <= 0 {
		occ = now
	}

	_, status, err := tx.UpsertNotification(dn.Notification{
		Draft: dn.Draft{
			NodeID:    p.NodeID,
			Topic:     topic,
			Severity:  dn.Critical,
			Subject:   "spoke-outbox",
			Title:     title,
			Body:      body,
			Audience:  dn.Audience{Kind: dn.Admins},
			DedupeKey: prefixedFP,
		},
		CreatedAt: now,
		LastAt:    now,
		EventKey:  eventKey,
	})
	if err != nil {
		return false, err
	}
	if status == port.NotifyReplay {
		return false, nil
	}
	nodeActive, globalActive, err := tx.CountActiveSignals(p.NodeID)
	if err != nil {
		return false, err
	}
	if globalActive >= MaxActiveSignalsGlobal || nodeActive >= MaxActiveSignalsPerNode {
		return false, nil
	}
	rec, becameActive, err := tx.UpsertSignal(dn.SignalRecord{
		ID:           m.newID(),
		Origin:       dn.OriginSpoke,
		NodeID:       p.NodeID,
		Topic:        topic,
		Severity:     dn.Critical,
		State:        dn.StateFiring,
		Fingerprint:  prefixedFP,
		DedupeKey:    prefixedFP,
		Subject:      "spoke-outbox",
		Title:        title,
		Body:         body,
		Labels:       labels,
		OccurredAt:   occ,
		ReceivedAt:   now,
		RepeatCount:  1,
		SpokeEpoch:   p.SpokeEpoch,
		FirstFiredAt: occ,
	})
	if err != nil {
		return false, err
	}
	if status == port.NotifyInserted || becameActive {
		ids, err := m.routeAndEnqueueLocked(tx, rec, groupKey, now)
		if err != nil {
			return false, err
		}
		return len(ids) > 0, nil
	}
	return false, nil
}
