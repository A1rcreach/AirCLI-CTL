package sqlite

import (
	"encoding/json"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
)

// ---- Spoke 3-table Dual-Layer Forward Outbox ----

func (t *txn) ForwardMetaGet() (notify.ForwardMeta, bool, error) {
	return queryOne(t.tx, func(r rowScanner) (notify.ForwardMeta, error) {
		var m notify.ForwardMeta
		var byTopicJSON, topFPJSON string
		var active int
		if err := r.Scan(
			&m.SpokeEpoch, &m.HubEpoch, &m.AckedStateSeq, &m.AckedEventSeq, &m.AckedOverflowSeq, &m.NextStateSeq, &m.NextEventSeq,
			&m.OverflowDropped, &byTopicJSON, &topFPJSON, &m.OverflowLastAt, &active, &m.OverflowSeq,
		); err != nil {
			return m, err
		}
		m.OverflowActive = active != 0
		m.OverflowByTopic = map[string]int64{}
		m.OverflowTopFP = map[string]int64{}
		if byTopicJSON != "" && byTopicJSON != "{}" {
			_ = json.Unmarshal([]byte(byTopicJSON), &m.OverflowByTopic)
		}
		if topFPJSON != "" && topFPJSON != "{}" {
			_ = json.Unmarshal([]byte(topFPJSON), &m.OverflowTopFP)
		}
		return m, nil
	}, `SELECT spoke_epoch,hub_epoch,acked_state_seq,acked_event_seq,acked_overflow_seq,next_state_seq,next_event_seq,
		overflow_dropped,overflow_by_topic_json,overflow_top_fp_json,overflow_last_at,overflow_active,overflow_seq
		FROM notify_forward_meta WHERE id=1`)
}

func (t *txn) ForwardMetaPut(m notify.ForwardMeta) error {
	byTopic := "{}"
	if len(m.OverflowByTopic) > 0 {
		if b, err := json.Marshal(m.OverflowByTopic); err == nil {
			byTopic = string(b)
		}
	}
	topFP := "{}"
	if len(m.OverflowTopFP) > 0 {
		if b, err := json.Marshal(m.OverflowTopFP); err == nil {
			topFP = string(b)
		}
	}
	_, err := t.exec(`INSERT INTO notify_forward_meta(id,spoke_epoch,hub_epoch,acked_state_seq,acked_event_seq,acked_overflow_seq,next_state_seq,next_event_seq,
		overflow_dropped,overflow_by_topic_json,overflow_top_fp_json,overflow_last_at,overflow_active,overflow_seq)
		VALUES(1,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			spoke_epoch=excluded.spoke_epoch,
			hub_epoch=excluded.hub_epoch,
			acked_state_seq=excluded.acked_state_seq,
			acked_event_seq=excluded.acked_event_seq,
			acked_overflow_seq=excluded.acked_overflow_seq,
			next_state_seq=excluded.next_state_seq,
			next_event_seq=excluded.next_event_seq,
			overflow_dropped=excluded.overflow_dropped,
			overflow_by_topic_json=excluded.overflow_by_topic_json,
			overflow_top_fp_json=excluded.overflow_top_fp_json,
			overflow_last_at=excluded.overflow_last_at,
			overflow_active=excluded.overflow_active,
			overflow_seq=excluded.overflow_seq`,
		m.SpokeEpoch, m.HubEpoch, m.AckedStateSeq, m.AckedEventSeq, m.AckedOverflowSeq, m.NextStateSeq, m.NextEventSeq,
		m.OverflowDropped, byTopic, topFP, m.OverflowLastAt, boolInt(m.OverflowActive), m.OverflowSeq)
	return err
}

const fwdActiveCols = `fingerprint,state,acked_state,state_seq,severity,topic,scope,repeat_count,flap_count,first_fired_at,last_fired_at,last_resolved_at,payload_json,updated_at,resolved_at`

func scanForwardActive(sc rowScanner) (notify.ForwardActiveRecord, error) {
	var r notify.ForwardActiveRecord
	var state, acked, sev string
	err := sc.Scan(&r.Fingerprint, &state, &acked, &r.StateSeq, &sev, &r.Topic, &r.Scope,
		&r.RepeatCount, &r.FlapCount, &r.FirstFiredAt, &r.LastFiredAt, &r.LastResolvedAt,
		&r.PayloadJSON, &r.UpdatedAt, &r.ResolvedAt)
	r.State = notify.SignalState(state)
	r.AckedState = notify.AckedState(acked)
	r.Severity = notify.Severity(sev)
	return r, err
}

func (t *txn) ForwardActiveGet(fp string) (notify.ForwardActiveRecord, bool, error) {
	return queryOne(t.tx, scanForwardActive, `SELECT `+fwdActiveCols+` FROM notify_forward_active WHERE fingerprint=?`, fp)
}

func (t *txn) ForwardActivePut(r notify.ForwardActiveRecord) error {
	_, err := t.exec(`INSERT INTO notify_forward_active(`+fwdActiveCols+`)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(fingerprint) DO UPDATE SET
			state=excluded.state,
			acked_state=excluded.acked_state,
			state_seq=excluded.state_seq,
			severity=excluded.severity,
			topic=excluded.topic,
			scope=excluded.scope,
			repeat_count=excluded.repeat_count,
			flap_count=excluded.flap_count,
			first_fired_at=excluded.first_fired_at,
			last_fired_at=excluded.last_fired_at,
			last_resolved_at=excluded.last_resolved_at,
			payload_json=excluded.payload_json,
			updated_at=excluded.updated_at,
			resolved_at=excluded.resolved_at`,
		r.Fingerprint, string(r.State), string(r.AckedState), r.StateSeq, string(r.Severity),
		r.Topic, r.Scope, r.RepeatCount, r.FlapCount, r.FirstFiredAt, r.LastFiredAt, r.LastResolvedAt,
		r.PayloadJSON, r.UpdatedAt, r.ResolvedAt)
	return err
}

func (t *txn) ForwardActiveDelete(fp string) error {
	_, err := t.exec(`DELETE FROM notify_forward_active WHERE fingerprint=?`, fp)
	return err
}

func (t *txn) ForwardActiveListPending(afterSeq int64, limit int) ([]notify.ForwardActiveRecord, error) {
	if limit <= 0 {
		limit = notify.MaxReportBatchItems
	}
	return queryAll(t.tx, scanForwardActive, `SELECT `+fwdActiveCols+` FROM notify_forward_active
		WHERE state_seq > ? ORDER BY state_seq ASC LIMIT ?`, afterSeq, limit)
}

// ForwardActiveListSnapshot uses keyset pagination (fingerprint > ?) — never OFFSET.
func (t *txn) ForwardActiveListSnapshot(afterFP string, limit int) ([]notify.ForwardActiveRecord, error) {
	if limit <= 0 {
		limit = notify.MaxReportBatchItems
	}
	return queryAll(t.tx, scanForwardActive, `SELECT `+fwdActiveCols+` FROM notify_forward_active
		WHERE state='firing' AND fingerprint > ? ORDER BY fingerprint ASC LIMIT ?`, afterFP, limit)
}

func (t *txn) ForwardActiveStats() (int, int64, error) {
	var count int
	var bytes int64
	err := t.tx.QueryRow(`SELECT COUNT(*), COALESCE(SUM(LENGTH(payload_json)+LENGTH(fingerprint)),0) FROM notify_forward_active`).Scan(&count, &bytes)
	return count, bytes, err
}

func (t *txn) ForwardActiveEvictOne() (string, string, bool, error) {
	type victim struct{ fp, topic string }
	v, ok, err := queryOne(t.tx, func(r rowScanner) (victim, error) {
		var v victim
		err := r.Scan(&v.fp, &v.topic)
		return v, err
	}, `SELECT fingerprint, topic FROM notify_forward_active
		ORDER BY
			CASE state WHEN 'resolved' THEN 0 ELSE 1 END ASC,
			CASE severity WHEN 'info' THEN 1 WHEN 'warning' THEN 2 WHEN 'error' THEN 3 ELSE 4 END ASC,
			updated_at ASC
		LIMIT 1`)
	if err != nil || !ok {
		return "", "", false, err
	}
	_, err = t.exec(`DELETE FROM notify_forward_active WHERE fingerprint=?`, v.fp)
	return v.fp, v.topic, err == nil, err
}

func (t *txn) ForwardActiveAck(maxSeq int64, rejected map[int64]bool, now int64) error {
	if maxSeq <= 0 {
		return nil
	}
	type item struct {
		fp    string
		state string
		seq   int64
	}
	list, err := queryAll(t.tx, func(r rowScanner) (item, error) {
		var it item
		err := r.Scan(&it.fp, &it.state, &it.seq)
		return it, err
	}, `SELECT fingerprint, state, state_seq FROM notify_forward_active WHERE state_seq > 0 AND state_seq <= ?`, maxSeq)
	if err != nil {
		return err
	}
	for _, it := range list {
		if rejected[it.seq] {
			// Permanently acknowledge past poison pill by removing it.
			if _, err := t.exec(`DELETE FROM notify_forward_active WHERE fingerprint=?`, it.fp); err != nil {
				return err
			}
			continue
		}
		acked := "firing"
		resAt := int64(0)
		if it.state == "resolved" {
			acked = "resolved"
			resAt = now
		}
		if _, err := t.exec(`UPDATE notify_forward_active SET acked_state=?, resolved_at=CASE WHEN ? > 0 AND resolved_at=0 THEN ? ELSE resolved_at END WHERE fingerprint=?`,
			acked, resAt, resAt, it.fp); err != nil {
			return err
		}
	}
	return nil
}

func (t *txn) ForwardActivePruneResolved(before int64) (int64, error) {
	return t.exec(`DELETE FROM notify_forward_active WHERE state='resolved' AND acked_state='resolved' AND resolved_at > 0 AND resolved_at < ?`, before)
}

func (t *txn) ForwardEventInsert(r notify.ForwardEventRecord) (int64, error) {
	res, err := t.tx.Exec(`INSERT INTO notify_forward_events(severity,topic,scope,payload_json,created_at) VALUES(?,?,?,?,?)`,
		string(r.Severity), r.Topic, r.Scope, r.PayloadJSON, r.CreatedAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (t *txn) ForwardEventListPending(afterSeq int64, limit int) ([]notify.ForwardEventRecord, error) {
	if limit <= 0 {
		limit = notify.MaxReportBatchItems
	}
	return queryAll(t.tx, func(sc rowScanner) (notify.ForwardEventRecord, error) {
		var r notify.ForwardEventRecord
		var sev string
		err := sc.Scan(&r.EventSeq, &sev, &r.Topic, &r.Scope, &r.PayloadJSON, &r.CreatedAt)
		r.Severity = notify.Severity(sev)
		return r, err
	}, `SELECT event_seq,severity,topic,scope,payload_json,created_at FROM notify_forward_events
		WHERE event_seq > ? ORDER BY event_seq ASC LIMIT ?`, afterSeq, limit)
}

func (t *txn) ForwardPendingCounts(ackedStateSeq, ackedEventSeq int64) (int64, int64, error) {
	var st, ev int64
	if err := t.tx.QueryRow(`SELECT COUNT(*) FROM notify_forward_active WHERE state_seq > ?`, ackedStateSeq).Scan(&st); err != nil {
		return 0, 0, err
	}
	if err := t.tx.QueryRow(`SELECT COUNT(*) FROM notify_forward_events WHERE event_seq > ?`, ackedEventSeq).Scan(&ev); err != nil {
		return st, 0, err
	}
	return st, ev, nil
}

func (t *txn) ForwardEventStats() (int, int64, error) {
	var count int
	var bytes int64
	err := t.tx.QueryRow(`SELECT COUNT(*), COALESCE(SUM(LENGTH(payload_json)),0) FROM notify_forward_events`).Scan(&count, &bytes)
	return count, bytes, err
}

func (t *txn) ForwardEventEvictOne() (string, bool, error) {
	type victim struct {
		seq   int64
		topic string
	}
	v, ok, err := queryOne(t.tx, func(r rowScanner) (victim, error) {
		var v victim
		err := r.Scan(&v.seq, &v.topic)
		return v, err
	}, `SELECT event_seq, topic FROM notify_forward_events
		ORDER BY
			CASE severity WHEN 'info' THEN 1 WHEN 'warning' THEN 2 WHEN 'error' THEN 3 ELSE 4 END ASC,
			event_seq ASC
		LIMIT 1`)
	if err != nil || !ok {
		return "", false, err
	}
	_, err = t.exec(`DELETE FROM notify_forward_events WHERE event_seq=?`, v.seq)
	return v.topic, err == nil, err
}

func (t *txn) ForwardEventDeleteUpTo(seq int64) error {
	if seq <= 0 {
		return nil
	}
	_, err := t.exec(`DELETE FROM notify_forward_events WHERE event_seq <= ?`, seq)
	return err
}

func (t *txn) ForwardEventDeleteSeqs(seqs []int64) error {
	if len(seqs) == 0 {
		return nil
	}
	args := make([]any, len(seqs))
	for i, s := range seqs {
		args[i] = s
	}
	q := "DELETE FROM notify_forward_events WHERE event_seq IN (?" + strings.Repeat(",?", len(seqs)-1) + ")"
	_, err := t.exec(q, args...)
	return err
}

func (t *txn) ForwardWipeAll() error {
	if _, err := t.exec(`DELETE FROM notify_forward_active`); err != nil {
		return err
	}
	if _, err := t.exec(`DELETE FROM notify_forward_events`); err != nil {
		return err
	}
	_, err := t.exec(`DELETE FROM notify_forward_meta`)
	return err
}

// ---- Hub Spoke-Report Receiver (Meta, Node Auth, Cursors) ----

func (t *txn) MetaGet(key string) (string, bool, error) {
	return queryOne(t.tx, scanScalar[string], `SELECT value FROM meta WHERE key=?`, key)
}

func (t *txn) MetaSet(key, val string) error {
	_, err := t.exec(`INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, val)
	return err
}

func (t *txn) NodeAuthInfo(nodeID string) (string, map[string]string, bool, error) {
	type authInfo struct {
		status string
		labels map[string]string
	}
	info, ok, err := queryOne(t.tx, func(r rowScanner) (authInfo, error) {
		var status, rawLabels string
		if err := r.Scan(&status, &rawLabels); err != nil {
			return authInfo{}, err
		}
		labels := map[string]string{}
		if rawLabels != "" && rawLabels != "{}" {
			_ = json.Unmarshal([]byte(rawLabels), &labels)
		}
		return authInfo{status: status, labels: labels}, nil
	}, `SELECT status, labels FROM nodes WHERE id=?`, nodeID)
	return info.status, info.labels, ok, err
}

func (t *txn) NodeCursorGet(nodeID string) (notify.NodeCursorRecord, bool, error) {
	return queryOne(t.tx, func(r rowScanner) (notify.NodeCursorRecord, error) {
		var c notify.NodeCursorRecord
		var snapInProg, overflow int
		err := r.Scan(
			&c.NodeID, &c.SpokeEpoch, &c.LastStateSeq, &c.LastEventSeq, &c.LastOverflowSeq, &c.LastSnapshotID,
			&snapInProg, &overflow, &c.LagEstimate, &c.UpdatedAt,
		)
		c.SnapshotInProgress = snapInProg != 0
		c.OverflowActive = overflow != 0
		return c, err
	}, `SELECT node_id,spoke_epoch,last_state_seq,last_event_seq,last_overflow_seq,last_snapshot_id,snapshot_in_progress,overflow_active,lag_estimate,updated_at
		FROM notify_node_cursors WHERE node_id=?`, nodeID)
}

func (t *txn) NodeCursorPut(c notify.NodeCursorRecord) error {
	_, err := t.exec(`INSERT INTO notify_node_cursors(node_id,spoke_epoch,last_state_seq,last_event_seq,last_overflow_seq,last_snapshot_id,snapshot_in_progress,overflow_active,lag_estimate,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node_id) DO UPDATE SET
			spoke_epoch=excluded.spoke_epoch,
			last_state_seq=excluded.last_state_seq,
			last_event_seq=excluded.last_event_seq,
			last_overflow_seq=excluded.last_overflow_seq,
			last_snapshot_id=excluded.last_snapshot_id,
			snapshot_in_progress=excluded.snapshot_in_progress,
			overflow_active=excluded.overflow_active,
			lag_estimate=excluded.lag_estimate,
			updated_at=excluded.updated_at`,
		c.NodeID, c.SpokeEpoch, c.LastStateSeq, c.LastEventSeq, c.LastOverflowSeq, c.LastSnapshotID,
		boolInt(c.SnapshotInProgress), boolInt(c.OverflowActive), c.LagEstimate, c.UpdatedAt)
	return err
}

func (t *txn) NodeCursorDelete(nodeID string) error {
	_, err := t.exec(`DELETE FROM notify_node_cursors WHERE node_id=?`, nodeID)
	return err
}

func (t *txn) ResolveNodeSignals(nodeID string, now int64) (int64, error) {
	// Resolve both active notify_signals and their corresponding inbox notifications.
	keys, err := queryAll(t.tx, scanScalar[string], `SELECT dedupe_key FROM notify_signals WHERE node_id=? AND state='firing' AND dedupe_key<>''`, nodeID)
	if err != nil {
		return 0, err
	}
	for _, k := range keys {
		if _, err := t.exec(`UPDATE notifications SET resolved_at=? WHERE dedupe_key=? AND resolved_at=0`, now, k); err != nil {
			return 0, err
		}
	}
	return t.exec(`UPDATE notify_signals SET state='resolved', resolved_at=?, last_resolved_at=? WHERE node_id=? AND state='firing'`, now, now, nodeID)
}

func (t *txn) SpokeMetricsSummary() (int64, int64, error) {
	var lagMax, overflowNodes int64
	err := t.tx.QueryRow(`SELECT COALESCE(MAX(lag_estimate),0), COALESCE(SUM(CASE WHEN overflow_active=1 THEN 1 ELSE 0 END),0) FROM notify_node_cursors`).Scan(&lagMax, &overflowNodes)
	return lagMax, overflowNodes, err
}
