package sqlite

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

const notCols = `n.id,n.node_id,n.topic,n.severity,n.subject,n.title,n.body,n.audience_kind,n.audience,n.dedupe_key,n.count,n.created_at,n.last_at`

func scanNotification(sc interface{ Scan(...any) error }, extra ...any) (notify.Notification, error) {
	var n notify.Notification
	var sev, kind, title, body string
	err := sc.Scan(append([]any{&n.ID, &n.NodeID, &n.Topic, &sev, &n.Subject, &title, &body, &kind, &n.Audience.Value, &n.DedupeKey, &n.Count, &n.CreatedAt, &n.LastAt}, extra...)...)
	n.Severity, n.Audience.Kind = notify.Severity(sev), notify.AudienceKind(kind)
	if err == nil {
		err = errors.Join(jsonstrict.Decode([]byte(title), &n.Title), jsonstrict.Decode([]byte(body), &n.Body))
	}
	return n, err
}

// textJSON is a title or body as stored (its JSON).
func textJSON(t notify.Text) string {
	b, _ := json.Marshal(t)
	return string(b)
}

func (t *txn) UpsertNotification(n notify.Notification) (notify.Notification, port.NotifyUpsert, error) {
	if n.EventKey != "" {
		var id int64
		err := t.tx.QueryRow(`SELECT notification_id FROM notification_events WHERE event_key=?`, n.EventKey).Scan(&id)
		if err == nil {
			n.ID = id
			return n, port.NotifyReplay, nil // this event was already applied
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return n, 0, err
		}
	}
	n, status, err := t.upsertNotification(n)
	if err == nil && n.EventKey != "" {
		_, err = t.exec(`INSERT INTO notification_events(event_key,notification_id) VALUES(?,?)`, n.EventKey, n.ID)
	}
	return n, status, err
}

func (t *txn) upsertNotification(n notify.Notification) (notify.Notification, port.NotifyUpsert, error) {
	if n.DedupeKey != "" {
		cur, err := scanNotification(t.tx.QueryRow(`SELECT `+notCols+` FROM notifications n WHERE dedupe_key=?`, n.DedupeKey))
		if err == nil {
			cur.Count++
			cur.LastAt = n.LastAt
			cur.NodeID = n.NodeID
			cur.Severity, cur.Title, cur.Body, cur.Subject = n.Severity, n.Title, n.Body, n.Subject
			cur.EventKey = n.EventKey
			if _, err := t.exec(`UPDATE notifications SET node_id=?, count=?, last_at=?, severity=?, title=?, body=?, subject=?, resolved_at=0 WHERE id=?`,
				cur.NodeID, cur.Count, cur.LastAt, string(cur.Severity), textJSON(cur.Title), textJSON(cur.Body), cur.Subject, cur.ID); err != nil {
				return cur, 0, err
			}
			_, err := t.exec(`DELETE FROM notification_reads WHERE notification_id=?`, cur.ID)
			return cur, port.NotifyUpdated, err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return n, 0, err
		}
	}
	n.Count = 1
	r, err := t.tx.Exec(`INSERT INTO notifications(node_id,topic,severity,subject,title,body,audience_kind,audience,dedupe_key,count,created_at,last_at)
		VALUES(?,?,?,?,?,?,?,?,?,1,?,?)`, n.NodeID, n.Topic, string(n.Severity), n.Subject, textJSON(n.Title), textJSON(n.Body), string(n.Audience.Kind), n.Audience.Value,
		n.DedupeKey, n.CreatedAt, n.LastAt)
	if err != nil {
		return n, 0, err
	}
	n.ID, err = r.LastInsertId()
	return n, port.NotifyInserted, err
}

// visible is the WHERE fragment of what a reader may see.
func visible(r port.NotifyReader) (string, []any) {
	conds := []string{`(n.audience_kind='account' AND n.audience=?)`}
	args := []any{r.User}
	if len(r.Roles) > 0 {
		conds = append(conds, `(n.audience_kind='role' AND n.audience IN (?`+strings.Repeat(",?", len(r.Roles)-1)+`))`)
		for _, role := range r.Roles {
			args = append(args, role)
		}
	}
	if r.Admin {
		conds = append(conds, `n.audience_kind='admins'`)
	}
	return "(n.resolved_at=0 AND (" + strings.Join(conds, " OR ") + "))", args
}

func (t *txn) ListNotifications(r port.NotifyReader, f port.NotifyFilter) ([]port.NotifyView, error) {
	where, args := visible(r)
	q := `SELECT ` + notCols + `, COALESCE(rd.read_at,0) FROM notifications n
		LEFT JOIN notification_reads rd ON rd.notification_id=n.id AND rd.account=? WHERE ` + where
	args = append([]any{r.User}, args...)
	if f.UnreadOnly {
		q += ` AND rd.read_at IS NULL`
	}
	if f.Topic != "" {
		q += ` AND n.topic=?`
		args = append(args, f.Topic)
	}
	if f.Severity != "" {
		q += ` AND n.severity=?`
		args = append(args, f.Severity)
	}
	if f.BeforeID > 0 {
		q += ` AND n.id<?`
		args = append(args, f.BeforeID)
	}
	q += ` ORDER BY n.id DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := t.tx.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.NotifyView
	for rows.Next() {
		var v port.NotifyView
		n, err := scanNotification(rows, &v.ReadAt)
		if err != nil {
			return nil, err
		}
		v.Notification, v.Read = n, v.ReadAt != 0
		out = append(out, v)
	}
	return out, rows.Err()
}

func (t *txn) CountNotifications(r port.NotifyReader) (int64, int64, error) {
	where, args := visible(r)
	var total, unread int64
	err := t.tx.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN rd.read_at IS NULL THEN 1 ELSE 0 END),0) FROM notifications n
		LEFT JOIN notification_reads rd ON rd.notification_id=n.id AND rd.account=? WHERE `+where, append([]any{r.User}, args...)...).Scan(&total, &unread)
	return total, unread, err
}

// visibleIDs keeps the ids the reader may see (others are silently
// ignored: no existence leak).
func (t *txn) visibleIDs(r port.NotifyReader, ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	where, args := visible(r)
	q := `SELECT n.id FROM notifications n WHERE n.id IN (?` + strings.Repeat(",?", len(ids)-1) + `) AND ` + where
	var a []any
	for _, id := range ids {
		a = append(a, id)
	}
	rows, err := t.tx.Query(q, append(a, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (t *txn) MarkRead(r port.NotifyReader, ids []int64, at int64) (int64, error) {
	ok, err := t.visibleIDs(r, ids)
	if err != nil {
		return 0, err
	}
	var n int64
	for _, id := range ok {
		k, err := t.exec(`INSERT INTO notification_reads(notification_id,account,read_at) VALUES(?,?,?) ON CONFLICT DO NOTHING`, id, r.User, at)
		if err != nil {
			return n, err
		}
		n += k
	}
	return n, nil
}

func (t *txn) MarkUnread(r port.NotifyReader, ids []int64) (int64, error) {
	ok, err := t.visibleIDs(r, ids)
	if err != nil {
		return 0, err
	}
	var n int64
	for _, id := range ok {
		k, err := t.exec(`DELETE FROM notification_reads WHERE notification_id=? AND account=?`, id, r.User)
		if err != nil {
			return n, err
		}
		n += k
	}
	return n, nil
}

func (t *txn) MarkAllRead(r port.NotifyReader, at int64) (int64, error) {
	where, args := visible(r)
	return t.exec(`INSERT INTO notification_reads(notification_id,account,read_at)
		SELECT n.id, ?, ? FROM notifications n WHERE `+where+` AND NOT EXISTS
		(SELECT 1 FROM notification_reads rd WHERE rd.notification_id=n.id AND rd.account=?)`,
		append(append([]any{r.User, at}, args...), r.User)...)
}

func (t *txn) PruneNotifications(before int64) (int64, error) {
	return t.exec(`DELETE FROM notifications WHERE last_at<?`, before)
}

func (t *txn) PruneSignals(before int64) (int64, error) {
	return t.exec(`DELETE FROM notify_signals WHERE (state='resolved' AND resolved_at>0 AND resolved_at<?) OR (fingerprint='' AND received_at<?)`, before, before)
}

func (t *txn) ResolveNotifications(dedupeKey string, at int64) (int64, error) {
	return t.exec(`UPDATE notifications SET resolved_at=? WHERE dedupe_key=? AND dedupe_key<>'' AND resolved_at=0`, at, dedupeKey)
}

// ---- Channels ----

func scanChannel(sc interface{ Scan(...any) error }) (notify.Channel, error) {
	var ch notify.Channel
	var kind, cfgJSON string
	var enabled int
	var sealed []byte
	if err := sc.Scan(&ch.ID, &ch.Name, &kind, &enabled, &cfgJSON, &sealed, &ch.CreatedAt, &ch.UpdatedAt); err != nil {
		return ch, err
	}
	ch.Kind = notify.ChannelKind(kind)
	ch.Enabled = enabled != 0
	ch.SecretSealed = sealed
	ch.HasSecret = len(sealed) > 0
	cfg, err := notify.ParseChannelConfig(ch.Kind, cfgJSON)
	if err != nil {
		return ch, err
	}
	ch.Config = cfg
	return ch, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (t *txn) CreateChannel(ch notify.Channel) error {
	cfgBytes, err := json.Marshal(ch.Config)
	if err != nil {
		return err
	}
	_, err = t.exec(`INSERT INTO notify_channels(id,name,kind,enabled,config_json,secret_sealed,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?)`,
		ch.ID, ch.Name, string(ch.Kind), boolInt(ch.Enabled), string(cfgBytes), ch.SecretSealed, ch.CreatedAt, ch.UpdatedAt)
	return err
}

func (t *txn) GetChannel(id string) (notify.Channel, bool, error) {
	ch, err := scanChannel(t.tx.QueryRow(`SELECT id,name,kind,enabled,config_json,secret_sealed,created_at,updated_at FROM notify_channels WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ch, false, nil
	}
	return ch, err == nil, err
}

func (t *txn) GetChannelByName(name string) (notify.Channel, bool, error) {
	ch, err := scanChannel(t.tx.QueryRow(`SELECT id,name,kind,enabled,config_json,secret_sealed,created_at,updated_at FROM notify_channels WHERE name=?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return ch, false, nil
	}
	return ch, err == nil, err
}

func (t *txn) ListChannels() ([]notify.Channel, error) {
	rows, err := t.tx.Query(`SELECT id,name,kind,enabled,config_json,secret_sealed,created_at,updated_at FROM notify_channels ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []notify.Channel
	for rows.Next() {
		ch, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

func (t *txn) ListEnabledChannels() ([]notify.Channel, error) {
	rows, err := t.tx.Query(`SELECT id,name,kind,enabled,config_json,secret_sealed,created_at,updated_at FROM notify_channels WHERE enabled=1 ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []notify.Channel
	for rows.Next() {
		ch, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

func (t *txn) UpdateChannel(ch notify.Channel) error {
	cfgBytes, err := json.Marshal(ch.Config)
	if err != nil {
		return err
	}
	_, err = t.exec(`UPDATE notify_channels SET name=?, enabled=?, config_json=?, secret_sealed=?, updated_at=? WHERE id=?`,
		ch.Name, boolInt(ch.Enabled), string(cfgBytes), ch.SecretSealed, ch.UpdatedAt, ch.ID)
	return err
}

func (t *txn) DeleteChannel(id string) (bool, error) {
	n, err := t.exec(`DELETE FROM notify_channels WHERE id=?`, id)
	return n > 0, err
}

// ---- Signals & Groups ----

const sigCols = `id,origin,node_id,topic,severity,state,fingerprint,dedupe_key,subject,title_json,body_json,labels_json,occurred_at,received_at,resolved_at,repeat_count,flap_count,spoke_epoch,first_fired_at,last_resolved_at`

func scanSignal(sc interface{ Scan(...any) error }) (notify.SignalRecord, error) {
	var s notify.SignalRecord
	var origin, sev, state, titleJSON, bodyJSON, labelsJSON string
	err := sc.Scan(&s.ID, &origin, &s.NodeID, &s.Topic, &sev, &state, &s.Fingerprint, &s.DedupeKey,
		&s.Subject, &titleJSON, &bodyJSON, &labelsJSON, &s.OccurredAt, &s.ReceivedAt, &s.ResolvedAt,
		&s.RepeatCount, &s.FlapCount, &s.SpokeEpoch, &s.FirstFiredAt, &s.LastResolvedAt)
	if err != nil {
		return s, err
	}
	s.Origin = notify.SignalOrigin(origin)
	s.Severity = notify.Severity(sev)
	s.State = notify.SignalState(state)
	err = errors.Join(
		jsonstrict.Decode([]byte(titleJSON), &s.Title),
		jsonstrict.Decode([]byte(bodyJSON), &s.Body),
	)
	if labelsJSON != "" && labelsJSON != "{}" {
		if jerr := json.Unmarshal([]byte(labelsJSON), &s.Labels); jerr != nil {
			err = errors.Join(err, jerr)
		}
	}
	return s, err
}

func signalLabelsJSON(m map[string]string) string {
	if len(m) == 0 {
		return "{}"
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func (t *txn) UpsertSignal(s notify.SignalRecord) (notify.SignalRecord, bool, error) {
	if s.Fingerprint != "" {
		cur, err := scanSignal(t.tx.QueryRow(`SELECT `+sigCols+` FROM notify_signals WHERE fingerprint=?`, s.Fingerprint))
		if err == nil {
			wasResolved := cur.State == notify.StateResolved
			cur.Origin = s.Origin
			cur.NodeID = s.NodeID
			cur.Topic = s.Topic
			cur.Severity = s.Severity
			cur.State = s.State
			cur.DedupeKey = s.DedupeKey
			cur.Subject = s.Subject
			cur.Title = s.Title
			cur.Body = s.Body
			cur.Labels = s.Labels
			cur.OccurredAt = s.OccurredAt
			cur.ReceivedAt = s.ReceivedAt
			cur.ResolvedAt = s.ResolvedAt
			if s.RepeatCount > cur.RepeatCount {
				cur.RepeatCount = s.RepeatCount
			} else {
				cur.RepeatCount++
			}
			if s.FlapCount > cur.FlapCount {
				cur.FlapCount = s.FlapCount
			} else if wasResolved {
				cur.FlapCount++
			}
			if s.SpokeEpoch != "" {
				cur.SpokeEpoch = s.SpokeEpoch
			}
			if s.FirstFiredAt > 0 && cur.FirstFiredAt == 0 {
				cur.FirstFiredAt = s.FirstFiredAt
			}
			if s.LastResolvedAt > 0 {
				cur.LastResolvedAt = s.LastResolvedAt
			}
			_, err = t.exec(`UPDATE notify_signals SET origin=?,node_id=?,topic=?,severity=?,state=?,dedupe_key=?,subject=?,title_json=?,body_json=?,labels_json=?,occurred_at=?,received_at=?,resolved_at=?,repeat_count=?,flap_count=?,spoke_epoch=?,first_fired_at=?,last_resolved_at=? WHERE id=?`,
				string(cur.Origin), cur.NodeID, cur.Topic, string(cur.Severity), string(s.State), cur.DedupeKey, cur.Subject,
				textJSON(cur.Title), textJSON(cur.Body), signalLabelsJSON(cur.Labels), cur.OccurredAt, cur.ReceivedAt,
				s.ResolvedAt, cur.RepeatCount, cur.FlapCount, cur.SpokeEpoch, cur.FirstFiredAt, cur.LastResolvedAt, cur.ID)
			return cur, wasResolved, err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return s, false, err
		}
	}
	if s.RepeatCount <= 0 {
		s.RepeatCount = 1
	}
	_, err := t.exec(`INSERT INTO notify_signals(`+sigCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		s.ID, string(s.Origin), s.NodeID, s.Topic, string(s.Severity), string(s.State), s.Fingerprint, s.DedupeKey,
		s.Subject, textJSON(s.Title), textJSON(s.Body), signalLabelsJSON(s.Labels), s.OccurredAt, s.ReceivedAt,
		s.ResolvedAt, s.RepeatCount, s.FlapCount, s.SpokeEpoch, s.FirstFiredAt, s.LastResolvedAt)
	return s, true, err
}

func (t *txn) ResolveSignalByFingerprint(fp string, resolvedAt int64) (notify.SignalRecord, bool, error) {
	cur, err := scanSignal(t.tx.QueryRow(`SELECT `+sigCols+` FROM notify_signals WHERE fingerprint=?`, fp))
	if errors.Is(err, sql.ErrNoRows) {
		return cur, false, nil
	}
	if err != nil {
		return cur, false, err
	}
	if cur.State == notify.StateResolved {
		return cur, false, nil
	}
	cur.State = notify.StateResolved
	cur.ResolvedAt = resolvedAt
	_, err = t.exec(`UPDATE notify_signals SET state='resolved', resolved_at=? WHERE id=?`, resolvedAt, cur.ID)
	return cur, err == nil, err
}

func (t *txn) GetSignal(id string) (notify.SignalRecord, bool, error) {
	s, err := scanSignal(t.tx.QueryRow(`SELECT `+sigCols+` FROM notify_signals WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return s, false, nil
	}
	return s, err == nil, err
}

func (t *txn) CountActiveSignals(nodeID string) (int64, int64, error) {
	var globalActive int64
	if err := t.tx.QueryRow(`SELECT COUNT(*) FROM notify_signals WHERE state='firing' AND fingerprint<>''`).Scan(&globalActive); err != nil {
		return 0, 0, err
	}
	var nodeActive int64
	if nodeID != "" {
		if err := t.tx.QueryRow(`SELECT COUNT(*) FROM notify_signals WHERE state='firing' AND fingerprint<>'' AND node_id=?`, nodeID).Scan(&nodeActive); err != nil {
			return 0, globalActive, err
		}
	}
	return nodeActive, globalActive, nil
}

func (t *txn) UpsertGroup(groupKey string, waitUntil, repeatSec, now int64) (bool, error) {
	var state string
	var lastSent int64
	err := t.tx.QueryRow(`SELECT state, last_sent_at FROM notify_groups WHERE group_key=?`, groupKey).Scan(&state, &lastSent)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = t.exec(`INSERT INTO notify_groups(group_key,state,group_wait_until,last_sent_at,repeat_interval_sec,created_at,updated_at)
			VALUES(?,'pending',?,0,?,?,?)`, groupKey, waitUntil, repeatSec, now, now)
		return false, err
	}
	if err != nil {
		return false, err
	}
	if state == "resolved" {
		// Re-firing a previously resolved group starts a fresh incident cycle.
		lastSent = 0
		_, err = t.exec(`UPDATE notify_groups SET state='pending', last_sent_at=0, group_wait_until=?, repeat_interval_sec=?, updated_at=? WHERE group_key=?`,
			waitUntil, repeatSec, now, groupKey)
		return false, err
	}
	_, err = t.exec(`UPDATE notify_groups SET state='pending', group_wait_until=?, repeat_interval_sec=?, updated_at=? WHERE group_key=?`,
		waitUntil, repeatSec, now, groupKey)
	return lastSent > 0, err
}

func (t *txn) MarkGroupSent(groupKey string, now int64) error {
	if groupKey == "" {
		return nil
	}
	_, err := t.exec(`UPDATE notify_groups SET state='sent', last_sent_at=?, updated_at=? WHERE group_key=?`, now, now, groupKey)
	return err
}

func (t *txn) CancelUnsentSignalDeliveries(signalID, defaultGroupKey, reason string, now int64) (int64, error) {
	groupSet := map[string]struct{}{}
	if defaultGroupKey != "" {
		groupSet[defaultGroupKey] = struct{}{}
	}
	if signalID != "" {
		rows, err := t.tx.Query(`SELECT DISTINCT group_key FROM notify_deliveries WHERE signal_id=? AND group_key<>''`, signalID)
		if err != nil {
			return 0, err
		}
		for rows.Next() {
			var gk string
			if err := rows.Scan(&gk); err != nil {
				rows.Close()
				return 0, err
			}
			groupSet[gk] = struct{}{}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return 0, err
		}
		rows.Close()
	}

	var cancelled int64
	if signalID != "" {
		var err error
		cancelled, err = t.exec(`UPDATE notify_deliveries SET state='cancelled', last_error=?, updated_at=? WHERE signal_id=? AND state IN ('queued','failed')`,
			reason, now, signalID)
		if err != nil {
			return cancelled, err
		}
	}

	// For each affected group, if no other firing fingerprinted signal remains,
	// mark the group resolved and reset one-tier escalation so future re-fires can re-arm.
	for gk := range groupSet {
		var remaining int64
		err := t.tx.QueryRow(`SELECT COUNT(*) FROM notify_deliveries d JOIN notify_signals s ON s.id=d.signal_id WHERE d.group_key=? AND s.state='firing' AND s.fingerprint<>''`, gk).Scan(&remaining)
		if err != nil {
			return cancelled, err
		}
		if remaining == 0 {
			if _, err := t.exec(`UPDATE notify_groups SET state='resolved', escalation_state='none', escalate_at=0, escalated_at=0, updated_at=? WHERE group_key=?`, now, gk); err != nil {
				return cancelled, err
			}
		}
	}
	return cancelled, nil
}

// ---- Delivery Outbox & Attempts ----

const delCols = `id,channel_id,signal_id,group_key,state,attempt,next_attempt_at,lease_token,lease_until,last_error,created_at,updated_at`

func scanDelivery(sc interface{ Scan(...any) error }) (notify.DeliveryRecord, error) {
	var d notify.DeliveryRecord
	var state string
	err := sc.Scan(&d.ID, &d.ChannelID, &d.SignalID, &d.GroupKey, &state, &d.Attempt,
		&d.NextAttemptAt, &d.LeaseToken, &d.LeaseUntil, &d.LastError, &d.CreatedAt, &d.UpdatedAt)
	d.State = notify.DeliveryState(state)
	return d, err
}

func (t *txn) EnqueueDelivery(d notify.DeliveryRecord) error {
	_, err := t.exec(`INSERT INTO notify_deliveries(`+delCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.ChannelID, d.SignalID, d.GroupKey, string(d.State), d.Attempt,
		d.NextAttemptAt, d.LeaseToken, d.LeaseUntil, d.LastError, d.CreatedAt, d.UpdatedAt)
	return err
}

func (t *txn) ListDueDeliveries(now int64, limit int) ([]notify.DeliveryRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := t.tx.Query(`SELECT `+delCols+` FROM notify_deliveries
		WHERE (state IN ('queued','failed') AND next_attempt_at<=?)
		   OR (state='leased' AND lease_until<=?)
		ORDER BY next_attempt_at ASC, created_at ASC LIMIT ?`, now, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []notify.DeliveryRecord
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (t *txn) ClaimDelivery(id, leaseToken string, now, leaseUntil int64) (bool, error) {
	n, err := t.exec(`UPDATE notify_deliveries
		SET state='leased', lease_token=?, lease_until=?, updated_at=?
		WHERE id=? AND ((state IN ('queued','failed') AND next_attempt_at<=?) OR (state='leased' AND lease_until<=?))`,
		leaseToken, leaseUntil, now, id, now, now)
	return n == 1, err
}

func (t *txn) CompleteDelivery(id, leaseToken string, state notify.DeliveryState, lastErr string, nextAttemptAt int64, attempt int, now int64) (bool, error) {
	n, err := t.exec(`UPDATE notify_deliveries
		SET state=?, last_error=?, next_attempt_at=?, attempt=?, lease_token='', lease_until=0, updated_at=?
		WHERE id=? AND lease_token=?`,
		string(state), lastErr, nextAttemptAt, attempt, now, id, leaseToken)
	return n == 1, err
}

func (t *txn) CancelDelivery(id, leaseToken, reason string, now int64) (bool, error) {
	n, err := t.exec(`UPDATE notify_deliveries
		SET state='cancelled', last_error=?, lease_token='', lease_until=0, updated_at=?
		WHERE id=? AND lease_token=?`,
		reason, now, id, leaseToken)
	return n == 1, err
}

func (t *txn) RecordAttempt(a notify.DeliveryAttempt) error {
	_, err := t.exec(`INSERT INTO notify_delivery_attempts(id,delivery_id,attempt,outcome,status_code,error,latency_ms,at)
		VALUES(?,?,?,?,?,?,?,?)`,
		a.ID, a.DeliveryID, a.Attempt, a.Outcome, a.StatusCode, a.Error, a.LatencyMS, a.At)
	return err
}

func (t *txn) PipelineStatus() (notify.PipelineStats, error) {
	st := notify.PipelineStats{
		QueueByState:   map[notify.DeliveryState]int64{},
		ChannelsByKind: map[notify.ChannelKind][2]int64{},
	}
	rows, err := t.tx.Query(`SELECT state, COUNT(*) FROM notify_deliveries GROUP BY state`)
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var state string
		var cnt int64
		if err := rows.Scan(&state, &cnt); err != nil {
			rows.Close()
			return st, err
		}
		ds := notify.DeliveryState(state)
		st.QueueByState[ds] = cnt
		if ds == notify.DeliveryDead {
			st.DeadCount = cnt
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return st, err
	}
	rows.Close()

	if err := t.tx.QueryRow(`SELECT COUNT(*) FROM notify_signals WHERE state='firing' AND fingerprint<>''`).Scan(&st.ActiveSignals); err != nil {
		return st, err
	}

	crows, err := t.tx.Query(`SELECT kind, COUNT(*), COALESCE(SUM(CASE WHEN enabled=1 THEN 1 ELSE 0 END),0) FROM notify_channels GROUP BY kind`)
	if err != nil {
		return st, err
	}
	defer crows.Close()
	for crows.Next() {
		var kind string
		var total, enabled int64
		if err := crows.Scan(&kind, &total, &enabled); err != nil {
			return st, err
		}
		st.ChannelsByKind[notify.ChannelKind(kind)] = [2]int64{total, enabled}
	}
	return st, crows.Err()
}
