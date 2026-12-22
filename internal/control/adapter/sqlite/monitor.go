package sqlite

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

func (t *txn) OpenFindingKeys() (map[string]bool, error) {
	rows, err := t.tx.Query(`SELECT key FROM monitor_findings WHERE resolved_at=0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out[k] = true
	}
	return out, rows.Err()
}

func (t *txn) PutFinding(f port.Finding, now int64) (bool, error) {
	r, err := t.tx.Exec(`UPDATE monitor_findings SET last_seen=?, severity=?, declared=?, detail=? WHERE key=? AND resolved_at=0`,
		now, f.Severity, f.Declared, f.Detail, f.Key)
	if err != nil {
		return false, err
	}
	if n, err := r.RowsAffected(); err != nil || n > 0 {
		return false, err
	}
	_, err = t.tx.Exec(`INSERT INTO monitor_findings(key,kind,subject,detail,severity,declared,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?)`,
		f.Key, f.Kind, f.Subject, f.Detail, f.Severity, f.Declared, now, now)
	return err == nil, err
}

func (t *txn) MarkNotified(keys []string, at int64) error {
	for _, k := range keys {
		if _, err := t.tx.Exec(`UPDATE monitor_findings SET last_notified=? WHERE key=? AND resolved_at=0`, at, k); err != nil {
			return err
		}
	}
	return nil
}

func (t *txn) ResolveFindings(cutoff, now int64) ([]string, error) {
	rows, err := t.tx.Query(`SELECT key FROM monitor_findings WHERE resolved_at=0 AND last_seen<?`, cutoff)
	if err != nil {
		return nil, err
	}
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			rows.Close()
			return nil, err
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if len(keys) == 0 {
		return nil, nil
	}
	_, err = t.tx.Exec(`UPDATE monitor_findings SET resolved_at=? WHERE resolved_at=0 AND last_seen<?`, now, cutoff)
	return keys, err
}

func (t *txn) PruneResolved(before int64) (int, error) {
	r, err := t.tx.Exec(`DELETE FROM monitor_findings WHERE resolved_at>0 AND resolved_at<?`, before)
	if err != nil {
		return 0, err
	}
	n, err := r.RowsAffected()
	return int(n), err
}

func (t *txn) ListFindings(openOnly bool) ([]port.Finding, error) {
	q := `SELECT id,key,kind,subject,detail,severity,declared,first_seen,last_seen,resolved_at,last_notified FROM monitor_findings`
	if openOnly {
		q += ` WHERE resolved_at=0`
	}
	rows, err := t.tx.Query(q + ` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.Finding
	for rows.Next() {
		var f port.Finding
		if err := rows.Scan(&f.ID, &f.Key, &f.Kind, &f.Subject, &f.Detail, &f.Severity, &f.Declared, &f.FirstSeen, &f.LastSeen, &f.ResolvedAt, &f.LastNotified); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (t *txn) RecordCompleteScan(startedAt int64) error {
	_, err := t.tx.Exec(`INSERT OR IGNORE INTO monitor_complete_scans(started_at) VALUES(?)`, startedAt)
	return err
}

func (t *txn) CompleteScanCutoff(n int) (int64, bool, error) {
	if n < 1 {
		return 0, false, nil
	}
	rows, err := t.tx.Query(`SELECT started_at FROM monitor_complete_scans ORDER BY started_at DESC LIMIT ?`, n)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()
	var times []int64
	for rows.Next() {
		var at int64
		if err := rows.Scan(&at); err != nil {
			return 0, false, err
		}
		times = append(times, at)
	}
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	if len(times) < n {
		return 0, false, nil
	}
	return times[n-1], true, nil
}

func (t *txn) PutScanChunk(c port.ScanChunk) error {
	_, err := t.tx.Exec(`INSERT INTO monitor_scan_chunks(scan_id,idx,total,findings) VALUES(?,?,?,?)
		ON CONFLICT(scan_id,idx) DO UPDATE SET total=excluded.total, findings=excluded.findings`,
		c.ScanID, c.Index, c.Total, c.Findings)
	return err
}

func (t *txn) PutScanSummary(s port.ScanSummary) (bool, error) {
	complete := 0
	if s.Complete {
		complete = 1
	}
	_, err := t.tx.Exec(`INSERT INTO monitor_scan_summaries(scan_id,mode,complete,started_at,finding_count,chunks,resolve_before) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(scan_id) DO UPDATE SET mode=excluded.mode, complete=excluded.complete, started_at=excluded.started_at,
		finding_count=excluded.finding_count, chunks=excluded.chunks, resolve_before=excluded.resolve_before`,
		s.ScanID, s.Mode, complete, s.StartedAt, s.FindingCount, s.Chunks, s.ResolveBefore)
	if err != nil {
		return false, err
	}
	return t.scanReady(s.ScanID, s.Chunks)
}

func (t *txn) scanReady(scanID string, chunks int) (bool, error) {
	if chunks <= 0 {
		return true, nil
	}
	var n int
	err := t.tx.QueryRow(`SELECT COUNT(*) FROM monitor_scan_chunks WHERE scan_id=?`, scanID).Scan(&n)
	return n >= chunks, err
}

func (t *txn) TakeScanReport(scanID string) (port.ScanSummary, []byte, bool, error) {
	var s port.ScanSummary
	var complete int
	err := t.tx.QueryRow(`SELECT scan_id,mode,complete,started_at,finding_count,chunks,resolve_before FROM monitor_scan_summaries WHERE scan_id=?`, scanID).
		Scan(&s.ScanID, &s.Mode, &complete, &s.StartedAt, &s.FindingCount, &s.Chunks, &s.ResolveBefore)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil, false, nil
	}
	if err != nil {
		return s, nil, false, err
	}
	s.Complete = complete != 0
	ready, err := t.scanReady(scanID, s.Chunks)
	if err != nil || !ready {
		return s, nil, false, err
	}
	rows, err := t.tx.Query(`SELECT findings FROM monitor_scan_chunks WHERE scan_id=? ORDER BY idx`, scanID)
	if err != nil {
		return s, nil, false, err
	}
	defer rows.Close()
	var all []json.RawMessage
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return s, nil, false, err
		}
		var part []json.RawMessage
		if err := jsonstrict.Decode(b, &part); err != nil {
			return s, nil, false, err
		}
		all = append(all, part...)
	}
	if err := rows.Err(); err != nil {
		return s, nil, false, err
	}
	out, err := json.Marshal(all)
	if err != nil {
		return s, nil, false, err
	}
	if _, err := t.tx.Exec(`DELETE FROM monitor_scan_chunks WHERE scan_id=?`, scanID); err != nil {
		return s, nil, false, err
	}
	if _, err := t.tx.Exec(`DELETE FROM monitor_scan_summaries WHERE scan_id=?`, scanID); err != nil {
		return s, nil, false, err
	}
	return s, out, true, nil
}

func (t *txn) PutPoints(ps []port.MetricPoint) error {
	for _, p := range ps {
		if _, err := t.tx.Exec(`INSERT INTO monitor_points(service_id,metric,at,value) VALUES(?,?,?,?)
			ON CONFLICT(service_id,metric,at) DO UPDATE SET value=excluded.value`, p.ServiceID, p.Metric, p.At, p.Value); err != nil {
			return err
		}
	}
	return nil
}

func (t *txn) PrunePoints(serviceID string, before int64) (int, error) {
	r, err := t.tx.Exec(`DELETE FROM monitor_points WHERE service_id=? AND at<?`, serviceID, before)
	if err != nil {
		return 0, err
	}
	n, err := r.RowsAffected()
	return int(n), err
}

func (t *txn) KeepPoints(keep []string) (int, error) {
	q, args := `DELETE FROM monitor_points`, []any{}
	if len(keep) > 0 {
		q += ` WHERE service_id NOT IN (?` + strings.Repeat(`,?`, len(keep)-1) + `)`
		for _, k := range keep {
			args = append(args, k)
		}
	}
	r, err := t.tx.Exec(q, args...)
	if err != nil {
		return 0, err
	}
	n, err := r.RowsAffected()
	return int(n), err
}

func (t *txn) ListPoints(serviceID string, metrics []string, since, until int64) ([]port.MetricPoint, error) {
	q := `SELECT service_id,metric,at,value FROM monitor_points WHERE service_id=? AND at>=? AND at<=?`
	args := []any{serviceID, since, until}
	if len(metrics) > 0 {
		q += ` AND metric IN (?` + strings.Repeat(`,?`, len(metrics)-1) + `)`
		for _, m := range metrics {
			args = append(args, m)
		}
	}
	q += ` ORDER BY at LIMIT ?`
	args = append(args, port.MaxListPoints)
	rows, err := t.tx.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.MetricPoint
	for rows.Next() {
		var p port.MetricPoint
		if err := rows.Scan(&p.ServiceID, &p.Metric, &p.At, &p.Value); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
