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

const notCols = `n.id,n.topic,n.severity,n.subject,n.title,n.body,n.audience_kind,n.audience,n.dedupe_key,n.count,n.created_at,n.last_at`

func scanNotification(sc interface{ Scan(...any) error }, extra ...any) (notify.Notification, error) {
	var n notify.Notification
	var sev, kind, title, body string
	err := sc.Scan(append([]any{&n.ID, &n.Topic, &sev, &n.Subject, &title, &body, &kind, &n.Audience.Value, &n.DedupeKey, &n.Count, &n.CreatedAt, &n.LastAt}, extra...)...)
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
			cur.Severity, cur.Title, cur.Body, cur.Subject = n.Severity, n.Title, n.Body, n.Subject
			cur.EventKey = n.EventKey
			if _, err := t.exec(`UPDATE notifications SET count=?, last_at=?, severity=?, title=?, body=?, subject=?, resolved_at=0 WHERE id=?`,
				cur.Count, cur.LastAt, string(cur.Severity), textJSON(cur.Title), textJSON(cur.Body), cur.Subject, cur.ID); err != nil {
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
	r, err := t.tx.Exec(`INSERT INTO notifications(topic,severity,subject,title,body,audience_kind,audience,dedupe_key,count,created_at,last_at)
		VALUES(?,?,?,?,?,?,?,?,1,?,?)`, n.Topic, string(n.Severity), n.Subject, textJSON(n.Title), textJSON(n.Body), string(n.Audience.Kind), n.Audience.Value,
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

func (t *txn) RecordDelivery(id int64, channel, state, errText string, at int64) error {
	_, err := t.exec(`INSERT INTO notification_deliveries(notification_id,channel,state,error,at) VALUES(?,?,?,?,?)
		ON CONFLICT(notification_id,channel) DO UPDATE SET state=excluded.state, error=excluded.error, at=excluded.at`, id, channel, state, errText, at)
	return err
}

func (t *txn) ListNotificationDeliveries(retryBefore, staleBefore int64, limit int) ([]port.NotificationDelivery, error) {
	rows, err := t.tx.Query(`SELECT `+notCols+`,d.channel FROM notification_deliveries d
		JOIN notifications n ON n.id=d.notification_id
		WHERE d.state='queued' OR (d.state='failed' AND d.at<=?) OR (d.state='sending' AND d.at<=?)
		ORDER BY d.at,n.id,d.channel LIMIT ?`, retryBefore, staleBefore, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.NotificationDelivery
	for rows.Next() {
		var item port.NotificationDelivery
		n, err := scanNotification(rows, &item.Channel)
		if err != nil {
			return nil, err
		}
		item.Notification = n
		out = append(out, item)
	}
	return out, rows.Err()
}

func (t *txn) ClaimNotificationDelivery(id int64, channel string, now, staleBefore int64) (bool, error) {
	n, err := t.exec(`UPDATE notification_deliveries SET state='sending',error='',at=?
		WHERE notification_id=? AND channel=? AND (state IN ('queued','failed') OR (state='sending' AND at<=?))`,
		now, id, channel, staleBefore)
	return n == 1, err
}

func (t *txn) PruneNotifications(before int64) (int64, error) {
	return t.exec(`DELETE FROM notifications WHERE last_at<?`, before)
}

func (t *txn) ResolveNotifications(dedupeKey string, at int64) (int64, error) {
	return t.exec(`UPDATE notifications SET resolved_at=? WHERE dedupe_key=? AND dedupe_key<>'' AND resolved_at=0`, at, dedupeKey)
}
