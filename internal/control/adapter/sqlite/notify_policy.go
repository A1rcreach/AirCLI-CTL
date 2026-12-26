package sqlite

import (
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyset"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/matcher"
)

// ---- Routes ----

func (t *txn) CreateRoute(r notify.Route) error {
	_, err := t.exec(`INSERT INTO notify_routes(
		id,name,priority,enabled,matchers_json,channel_ids_json,continue_chain,
		group_by_json,group_wait_sec,repeat_interval_sec,escalate_after_sec,
		escalate_channel_ids_json,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.Name, r.Priority, boolInt(r.Enabled),
		JSONCol[[]matcher.Spec]{Val: r.Matchers, Empty: "[]"}, JSONCol[[]string]{Val: r.ChannelIDs, Empty: "[]"}, boolInt(r.ContinueChain),
		JSONCol[[]string]{Val: r.GroupBy, Empty: "[]"}, r.GroupWaitSec, r.RepeatIntervalSec,
		r.EscalateAfterSec, JSONCol[[]string]{Val: r.EscalateChannelIDs, Empty: "[]"}, r.CreatedAt, r.UpdatedAt)
	return err
}

func (t *txn) UpdateRoute(r notify.Route) error {
	_, err := t.exec(`UPDATE notify_routes SET
		name=?,priority=?,enabled=?,matchers_json=?,channel_ids_json=?,continue_chain=?,
		group_by_json=?,group_wait_sec=?,repeat_interval_sec=?,escalate_after_sec=?,
		escalate_channel_ids_json=?,updated_at=? WHERE id=?`,
		r.Name, r.Priority, boolInt(r.Enabled),
		JSONCol[[]matcher.Spec]{Val: r.Matchers, Empty: "[]"}, JSONCol[[]string]{Val: r.ChannelIDs, Empty: "[]"}, boolInt(r.ContinueChain),
		JSONCol[[]string]{Val: r.GroupBy, Empty: "[]"}, r.GroupWaitSec, r.RepeatIntervalSec,
		r.EscalateAfterSec, JSONCol[[]string]{Val: r.EscalateChannelIDs, Empty: "[]"}, r.UpdatedAt, r.ID)
	return err
}

func (t *txn) DeleteRoute(id string) (bool, error) {
	n, err := t.exec(`DELETE FROM notify_routes WHERE id=?`, id)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func scanRoute(sc rowScanner) (notify.Route, error) {
	var r notify.Route
	var enabled, cont int
	var mJSON, chJSON, gbJSON, escJSON string
	if err := sc.Scan(&r.ID, &r.Name, &r.Priority, &enabled, &mJSON, &chJSON, &cont,
		&gbJSON, &r.GroupWaitSec, &r.RepeatIntervalSec, &r.EscalateAfterSec, &escJSON,
		&r.CreatedAt, &r.UpdatedAt); err != nil {
		return r, err
	}
	r.Enabled = enabled != 0
	r.ContinueChain = cont != 0
	var err error
	if r.Matchers, err = DecodeJSON(mJSON, []matcher.Spec{}); err != nil {
		return r, err
	}
	if r.ChannelIDs, err = DecodeJSON(chJSON, []string{}); err != nil {
		return r, err
	}
	if r.GroupBy, err = DecodeJSON(gbJSON, []string(nil)); err != nil {
		return r, err
	}
	if r.EscalateChannelIDs, err = DecodeJSON(escJSON, []string(nil)); err != nil {
		return r, err
	}
	if r.Matchers == nil {
		r.Matchers = []matcher.Spec{}
	}
	if r.ChannelIDs == nil {
		r.ChannelIDs = []string{}
	}
	return r, nil
}

const routeCols = `id,name,priority,enabled,matchers_json,channel_ids_json,continue_chain,group_by_json,group_wait_sec,repeat_interval_sec,escalate_after_sec,escalate_channel_ids_json,created_at,updated_at`

func (t *txn) GetRoute(id string) (notify.Route, bool, error) {
	return queryOne(t.tx, scanRoute, `SELECT `+routeCols+` FROM notify_routes WHERE id=?`, id)
}

func (t *txn) ListRoutes() ([]notify.Route, error) {
	return queryAll(t.tx, scanRoute, `SELECT `+routeCols+` FROM notify_routes ORDER BY priority ASC, id ASC`)
}

// ---- Silences ----

func (t *txn) CreateSilence(s notify.Silence) error {
	_, err := t.exec(`INSERT INTO notify_silences(id,matchers_json,starts_at,ends_at,comment,created_by,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?)`,
		s.ID, JSONCol[[]matcher.Spec]{Val: s.Matchers, Empty: "[]"}, s.StartsAt, s.EndsAt, s.Comment, s.CreatedBy, s.CreatedAt, s.UpdatedAt)
	return err
}

func (t *txn) UpdateSilence(s notify.Silence) error {
	_, err := t.exec(`UPDATE notify_silences SET matchers_json=?,starts_at=?,ends_at=?,comment=?,updated_at=? WHERE id=?`,
		JSONCol[[]matcher.Spec]{Val: s.Matchers, Empty: "[]"}, s.StartsAt, s.EndsAt, s.Comment, s.UpdatedAt, s.ID)
	return err
}

func (t *txn) DeleteSilence(id string) (bool, error) {
	n, err := t.exec(`DELETE FROM notify_silences WHERE id=?`, id)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func scanSilence(sc rowScanner) (notify.Silence, error) {
	var s notify.Silence
	var mJSON string
	if err := sc.Scan(&s.ID, &mJSON, &s.StartsAt, &s.EndsAt, &s.Comment, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt); err != nil {
		return s, err
	}
	var err error
	if s.Matchers, err = DecodeJSON(mJSON, []matcher.Spec{}); err != nil {
		return s, err
	}
	if s.Matchers == nil {
		s.Matchers = []matcher.Spec{}
	}
	return s, nil
}

func (t *txn) GetSilence(id string) (notify.Silence, bool, error) {
	return queryOne(t.tx, scanSilence, `SELECT id,matchers_json,starts_at,ends_at,comment,created_by,created_at,updated_at FROM notify_silences WHERE id=?`, id)
}

func (t *txn) ListSilences() ([]notify.Silence, error) {
	return queryAll(t.tx, scanSilence, `SELECT id,matchers_json,starts_at,ends_at,comment,created_by,created_at,updated_at FROM notify_silences ORDER BY ends_at DESC, id ASC`)
}

// ---- Inhibit Rules ----

func (t *txn) CreateInhibitRule(r notify.InhibitRule) error {
	_, err := t.exec(`INSERT INTO notify_inhibit_rules(id,name,enabled,source_matchers_json,target_matchers_json,equal_labels_json,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?)`,
		r.ID, r.Name, boolInt(r.Enabled), JSONCol[[]matcher.Spec]{Val: r.SourceMatchers, Empty: "[]"}, JSONCol[[]matcher.Spec]{Val: r.TargetMatchers, Empty: "[]"}, JSONCol[[]string]{Val: r.EqualLabels, Empty: "[]"}, r.CreatedAt, r.UpdatedAt)
	return err
}

func (t *txn) UpdateInhibitRule(r notify.InhibitRule) error {
	_, err := t.exec(`UPDATE notify_inhibit_rules SET name=?,enabled=?,source_matchers_json=?,target_matchers_json=?,equal_labels_json=?,updated_at=? WHERE id=?`,
		r.Name, boolInt(r.Enabled), JSONCol[[]matcher.Spec]{Val: r.SourceMatchers, Empty: "[]"}, JSONCol[[]matcher.Spec]{Val: r.TargetMatchers, Empty: "[]"}, JSONCol[[]string]{Val: r.EqualLabels, Empty: "[]"}, r.UpdatedAt, r.ID)
	return err
}

func (t *txn) DeleteInhibitRule(id string) (bool, error) {
	n, err := t.exec(`DELETE FROM notify_inhibit_rules WHERE id=?`, id)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func scanInhibitRule(sc rowScanner) (notify.InhibitRule, error) {
	var r notify.InhibitRule
	var enabled int
	var smJSON, tmJSON, eqJSON string
	if err := sc.Scan(&r.ID, &r.Name, &enabled, &smJSON, &tmJSON, &eqJSON, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return r, err
	}
	r.Enabled = enabled != 0
	var err error
	if r.SourceMatchers, err = DecodeJSON(smJSON, []matcher.Spec(nil)); err != nil {
		return r, err
	}
	if r.TargetMatchers, err = DecodeJSON(tmJSON, []matcher.Spec(nil)); err != nil {
		return r, err
	}
	if r.EqualLabels, err = DecodeJSON(eqJSON, []string(nil)); err != nil {
		return r, err
	}
	return r, nil
}

func (t *txn) GetInhibitRule(id string) (notify.InhibitRule, bool, error) {
	return queryOne(t.tx, scanInhibitRule, `SELECT id,name,enabled,source_matchers_json,target_matchers_json,equal_labels_json,created_at,updated_at FROM notify_inhibit_rules WHERE id=?`, id)
}

func (t *txn) ListInhibitRules() ([]notify.InhibitRule, error) {
	return queryAll(t.tx, scanInhibitRule, `SELECT id,name,enabled,source_matchers_json,target_matchers_json,equal_labels_json,created_at,updated_at FROM notify_inhibit_rules ORDER BY name ASC, id ASC`)
}

// ---- Active Signals & One-Tier Escalation ----

func (t *txn) ListActiveSignals() ([]notify.SignalRecord, error) {
	return queryAll(t.tx, scanSignal, `SELECT `+sigCols+` FROM notify_signals WHERE state='firing' AND fingerprint<>''`)
}

func (t *txn) FirstFiringSignalInGroup(groupKey string) (notify.SignalRecord, bool, error) {
	return queryOne(t.tx, scanSignal, `SELECT `+sigCols+` FROM notify_signals WHERE state='firing' AND fingerprint<>'' AND id IN (SELECT signal_id FROM notify_deliveries WHERE group_key=?) ORDER BY received_at ASC LIMIT 1`, groupKey)
}

func (t *txn) ArmGroupEscalation(groupKey, signalID string, escalateAt int64, channelIDs []string, now int64) error {
	_, err := t.exec(`UPDATE notify_groups
		SET escalate_at=?, escalation_state='armed', escalate_channel_ids_json=?, signal_id=?, updated_at=?
		WHERE group_key=? AND escalation_state IN ('none','cancelled')`,
		escalateAt, JSONCol[[]string]{Val: channelIDs, Empty: "[]"}, signalID, now, groupKey)
	return err
}

const groupRecordCols = `group_key,group_wait_until,last_sent_at,repeat_interval_sec,escalate_at,escalated_at,escalation_state,escalate_channel_ids_json,signal_id,updated_at`

func scanGroupRecord(sc rowScanner) (notify.GroupRecord, error) {
	var g notify.GroupRecord
	var st, escJSON string
	if err := sc.Scan(&g.GroupKey, &g.WaitUntil, &g.LastSentAt, &g.RepeatAfterAt,
		&g.EscalateAt, &g.EscalatedAt, &st, &escJSON, &g.SignalID, &g.UpdatedAt); err != nil {
		return g, err
	}
	g.EscalationState = notify.EscalationState(st)
	var err error
	if g.EscalateChannelIDs, err = DecodeJSON(escJSON, []string(nil)); err != nil {
		return g, err
	}
	return g, nil
}

func (t *txn) ListDueEscalations(now int64, limit int) ([]notify.GroupRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	return queryAll(t.tx, scanGroupRecord, `SELECT `+groupRecordCols+`
		FROM notify_groups WHERE escalation_state='armed' AND escalate_at>0 AND escalate_at<=?
		ORDER BY escalate_at ASC LIMIT ?`, now, limit)
}

func (t *txn) MarkGroupEscalated(groupKey string, now int64) (bool, error) {
	n, err := t.exec(`UPDATE notify_groups
		SET escalation_state='fired', escalated_at=?, updated_at=?
		WHERE group_key=? AND escalation_state='armed'`, now, now, groupKey)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (t *txn) CancelGroupEscalation(groupKey string, now int64) error {
	_, err := t.exec(`UPDATE notify_groups
		SET escalation_state='cancelled', updated_at=?
		WHERE group_key=? AND escalation_state='armed'`, now, groupKey)
	return err
}

func (t *txn) ListDueRepeats(now, afterDueAt int64, afterGroupKey string, limit int) ([]notify.GroupRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	return queryAll(t.tx, scanGroupRecord, `SELECT `+groupRecordCols+`
		FROM notify_groups
		WHERE state='sent' AND repeat_interval_sec>0 AND last_sent_at>0
			AND (last_sent_at+repeat_interval_sec)<=?
			AND ((last_sent_at+repeat_interval_sec)>? OR ((last_sent_at+repeat_interval_sec)=? AND group_key>?))
		ORDER BY (last_sent_at+repeat_interval_sec) ASC, group_key ASC LIMIT ?`,
		now, afterDueAt, afterDueAt, afterGroupKey, limit)
}

func (t *txn) ClaimGroupRepeat(groupKey string, prevLastSentAt, now int64) (bool, error) {
	n, err := t.exec(`UPDATE notify_groups
		SET last_sent_at=?, updated_at=?
		WHERE group_key=? AND state='sent' AND repeat_interval_sec>0 AND last_sent_at=? AND last_sent_at+repeat_interval_sec<=?`,
		now, now, groupKey, prevLastSentAt, now)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (t *txn) UpdateGroupRepeatInterval(groupKey string, repeatSec, now int64) error {
	_, err := t.exec(`UPDATE notify_groups
		SET repeat_interval_sec=?, updated_at=?
		WHERE group_key=? AND state='sent'`, repeatSec, now, groupKey)
	return err
}

func (t *txn) ResolveEmptyGroup(groupKey string, now int64) error {
	_, err := t.exec(`UPDATE notify_groups
		SET state='resolved', escalation_state='none', escalate_at=0, escalated_at=0, updated_at=?
		WHERE group_key=? AND state='sent'`, now, groupKey)
	return err
}

// ---- DLQ & Delivery Inspection ----

func (t *txn) ListDeliveries(f port.DeliveryFilter) ([]notify.DeliveryRecord, string, error) {
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var conds []string
	var args []any
	if f.State != "" {
		conds = append(conds, "d.state=?")
		args = append(args, f.State)
	}
	if f.ChannelID != "" {
		conds = append(conds, "d.channel_id=?")
		args = append(args, f.ChannelID)
	}
	if f.GroupKey != "" {
		conds = append(conds, "d.group_key=?")
		args = append(args, f.GroupKey)
	}
	if f.Topic != "" {
		conds = append(conds, "s.topic=?")
		args = append(args, f.Topic)
	}
	if f.Cursor != "" {
		cur, err := keyset.Parse(f.Cursor, keyset.DefaultMaxIDLen)
		if err != nil {
			return nil, "", fault.New(fault.Invalid, "invalid delivery cursor")
		}
		conds = append(conds, "(d.created_at < ? OR (d.created_at = ? AND d.id < ?))")
		args = append(args, cur.TS, cur.TS, cur.ID)
	}
	q := `SELECT d.id,d.channel_id,d.signal_id,d.group_key,d.state,d.attempt,d.next_attempt_at,d.lease_token,d.lease_until,d.last_error,d.created_at,d.updated_at
		FROM notify_deliveries d LEFT JOIN notify_signals s ON s.id=d.signal_id`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY d.created_at DESC, d.id DESC LIMIT ?"
	args = append(args, limit+1)

	out, err := queryAll(t.tx, scanDelivery, q, args...)
	if err != nil {
		return nil, "", err
	}
	var nextCursor string
	if len(out) > limit {
		out = out[:limit]
		last := out[len(out)-1]
		nextCursor = keyset.Format(last.CreatedAt, last.ID)
	}
	return out, nextCursor, nil
}

func (t *txn) GetDelivery(id string) (notify.DeliveryRecord, bool, error) {
	return queryOne(t.tx, scanDelivery, `SELECT `+delCols+` FROM notify_deliveries WHERE id=?`, id)
}

func (t *txn) ListDeliveryAttempts(deliveryID string) ([]notify.DeliveryAttempt, error) {
	return queryAll(t.tx, func(r rowScanner) (notify.DeliveryAttempt, error) {
		var a notify.DeliveryAttempt
		err := r.Scan(&a.ID, &a.DeliveryID, &a.Attempt, &a.Outcome, &a.StatusCode, &a.Error, &a.LatencyMS, &a.At)
		return a, err
	}, `SELECT id,delivery_id,attempt,outcome,status_code,error,latency_ms,at
		FROM notify_delivery_attempts WHERE delivery_id=? ORDER BY attempt ASC, at ASC`, deliveryID)
}

func (t *txn) ReplayDelivery(id string, now int64) (bool, error) {
	n, err := t.exec(`UPDATE notify_deliveries
		SET state='queued', attempt=0, next_attempt_at=?, lease_token='', lease_until=0, last_error='', updated_at=?
		WHERE id=? AND state='dead'`, now, now, id)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (t *txn) DiscardDelivery(id, reason string, now int64) (bool, error) {
	if reason == "" {
		reason = "discarded by operator"
	}
	n, err := t.exec(`UPDATE notify_deliveries
		SET state='cancelled', lease_token='', lease_until=0, last_error=?, updated_at=?
		WHERE id=? AND state IN ('dead','queued','failed')`, reason, now, id)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}
