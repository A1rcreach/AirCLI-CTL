package sqlite

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
)

func (t *txn) PutFiringAlert(a port.FiringAlert) error {
	_, err := t.exec(`INSERT INTO monitor_firing_alerts(alert_key,service_id,service_name,rule_json,measure,since,updated_at)
		VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(alert_key) DO UPDATE SET
			service_id=excluded.service_id,
			service_name=excluded.service_name,
			rule_json=excluded.rule_json,
			measure=excluded.measure,
			since=excluded.since,
			updated_at=excluded.updated_at`,
		a.AlertKey, a.ServiceID, a.ServiceName, a.RuleJSON, a.Measure, a.Since, a.UpdatedAt)
	return err
}

func (t *txn) DeleteFiringAlert(alertKey string) error {
	_, err := t.exec(`DELETE FROM monitor_firing_alerts WHERE alert_key=?`, alertKey)
	return err
}

func (t *txn) ListFiringAlerts() ([]port.FiringAlert, error) {
	rows, err := t.tx.Query(`SELECT alert_key,service_id,service_name,rule_json,measure,since,updated_at
		FROM monitor_firing_alerts ORDER BY alert_key ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.FiringAlert
	for rows.Next() {
		var a port.FiringAlert
		if err := rows.Scan(&a.AlertKey, &a.ServiceID, &a.ServiceName, &a.RuleJSON, &a.Measure, &a.Since, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (t *txn) EnqueueOutbox(rec outbox.Record) error {
	maxAttempts := rec.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = outbox.DefaultMaxAttempts
	}
	state := rec.State
	if state == "" {
		state = outbox.StatePending
	}
	_, err := t.exec(`INSERT OR IGNORE INTO ctl_outbox(
		id,topic,dedupe_key,payload,state,attempts,max_attempts,next_attempt_at,
		lease_token,lease_until,last_error,created_at,updated_at
	) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		rec.ID, rec.Topic, rec.DedupeKey, rec.Payload, string(state), rec.Attempts, maxAttempts,
		rec.NextAttemptAt, rec.LeaseToken, rec.LeaseUntil, rec.LastError, rec.CreatedAt, rec.UpdatedAt)
	return err
}

func (t *txn) ClaimDueOutbox(now int64, leaseToken string, leaseUntil int64, limit int) ([]outbox.Record, error) {
	if limit <= 0 {
		limit = 32
	}
	rows, err := t.tx.Query(`SELECT id,topic,dedupe_key,payload,state,attempts,max_attempts,
		next_attempt_at,lease_token,lease_until,last_error,created_at,updated_at
		FROM ctl_outbox
		WHERE (state='pending' AND next_attempt_at<=?) OR (state='leased' AND lease_until<=?)
		ORDER BY next_attempt_at ASC, created_at ASC, id ASC
		LIMIT ?`, now, now, limit)
	if err != nil {
		return nil, err
	}
	var out []outbox.Record
	for rows.Next() {
		var r outbox.Record
		var st string
		if err := rows.Scan(&r.ID, &r.Topic, &r.DedupeKey, &r.Payload, &st, &r.Attempts, &r.MaxAttempts,
			&r.NextAttemptAt, &r.LeaseToken, &r.LeaseUntil, &r.LastError, &r.CreatedAt, &r.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		r.State = outbox.State(st)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	claimed := make([]outbox.Record, 0, len(out))
	for _, r := range out {
		n, err := t.exec(`UPDATE ctl_outbox SET state='leased', lease_token=?, lease_until=?, updated_at=?
			WHERE id=? AND ((state='pending' AND next_attempt_at<=?) OR (state='leased' AND lease_until<=?))`,
			leaseToken, leaseUntil, now, r.ID, now, now)
		if err != nil {
			return nil, err
		}
		if n == 1 {
			r.State = outbox.StateLeased
			r.LeaseToken = leaseToken
			r.LeaseUntil = leaseUntil
			r.UpdatedAt = now
			claimed = append(claimed, r)
		}
	}
	return claimed, nil
}

func (t *txn) MarkOutboxSent(id, leaseToken string, now int64) error {
	_, err := t.exec(`UPDATE ctl_outbox SET state='sent', lease_token='', lease_until=0, updated_at=?
		WHERE id=? AND lease_token=?`, now, id, leaseToken)
	return err
}

func (t *txn) MarkOutboxRetry(id, leaseToken string, attempts int, nextAttemptAt int64, lastErr string, now int64) error {
	_, err := t.exec(`UPDATE ctl_outbox SET state='pending', attempts=?, next_attempt_at=?, last_error=?,
		lease_token='', lease_until=0, updated_at=? WHERE id=? AND lease_token=?`,
		attempts, nextAttemptAt, lastErr, now, id, leaseToken)
	return err
}

func (t *txn) MarkOutboxDead(id, leaseToken string, attempts int, lastErr string, now int64) error {
	_, err := t.exec(`UPDATE ctl_outbox SET state='dead', attempts=?, last_error=?,
		lease_token='', lease_until=0, updated_at=? WHERE id=? AND lease_token=?`,
		attempts, lastErr, now, id, leaseToken)
	return err
}

func (t *txn) ResetLeasedOutbox(now int64) (int64, error) {
	return t.exec(`UPDATE ctl_outbox SET state='pending', lease_token='', lease_until=0, next_attempt_at=?, updated_at=?
		WHERE state='leased'`, now, now)
}
