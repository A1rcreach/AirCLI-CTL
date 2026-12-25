package sqlite

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

func (t *txn) OpenFindingKeys() (map[string]bool, error) {
	out := map[string]bool{}
	for k, err := range querySeq(t.tx, scanScalar[string], `SELECT key FROM monitor_findings WHERE resolved_at=0`) {
		if err != nil {
			return nil, err
		}
		out[k] = true
	}
	return out, nil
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
	keys, err := queryAll(t.tx, scanScalar[string], `SELECT key FROM monitor_findings WHERE resolved_at=0 AND last_seen<?`, cutoff)
	if err != nil || len(keys) == 0 {
		return keys, err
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
	return queryAll(t.tx, func(r rowScanner) (port.Finding, error) {
		var f port.Finding
		err := r.Scan(&f.ID, &f.Key, &f.Kind, &f.Subject, &f.Detail, &f.Severity, &f.Declared, &f.FirstSeen, &f.LastSeen, &f.ResolvedAt, &f.LastNotified)
		return f, err
	}, q+` ORDER BY id`)
}

func (t *txn) RecordCompleteScan(startedAt int64) error {
	_, err := t.tx.Exec(`INSERT OR IGNORE INTO monitor_complete_scans(started_at) VALUES(?)`, startedAt)
	return err
}

func (t *txn) CompleteScanCutoff(n int) (int64, bool, error) {
	if n < 1 {
		return 0, false, nil
	}
	times, err := queryAll(t.tx, scanScalar[int64], `SELECT started_at FROM monitor_complete_scans ORDER BY started_at DESC LIMIT ?`, n)
	if err != nil || len(times) < n {
		return 0, false, err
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
	if chunks < 0 {
		return false, nil
	}
	type chunkMeta struct{ idx, total int }
	rows, err := queryAll(t.tx, func(r rowScanner) (chunkMeta, error) {
		var m chunkMeta
		err := r.Scan(&m.idx, &m.total)
		return m, err
	}, `SELECT idx, total FROM monitor_scan_chunks WHERE scan_id=? ORDER BY idx ASC`, scanID)
	if err != nil {
		return false, err
	}
	if len(rows) != chunks {
		return false, nil
	}
	for i, m := range rows {
		if m.idx != i || m.total != chunks {
			return false, nil
		}
	}
	return true, nil
}

func (t *txn) TakeScanReport(scanID string) (port.ScanSummary, []byte, bool, error) {
	s, ok, err := queryOne(t.tx, func(r rowScanner) (port.ScanSummary, error) {
		var s port.ScanSummary
		var complete int
		err := r.Scan(&s.ScanID, &s.Mode, &complete, &s.StartedAt, &s.FindingCount, &s.Chunks, &s.ResolveBefore)
		s.Complete = complete != 0
		return s, err
	}, `SELECT scan_id,mode,complete,started_at,finding_count,chunks,resolve_before FROM monitor_scan_summaries WHERE scan_id=?`, scanID)
	if err != nil || !ok {
		return s, nil, false, err
	}
	ready, err := t.scanReady(scanID, s.Chunks)
	if err != nil || !ready {
		return s, nil, false, err
	}
	var all []json.RawMessage
	for b, err := range querySeq(t.tx, scanScalar[[]byte], `SELECT findings FROM monitor_scan_chunks WHERE scan_id=? ORDER BY idx`, scanID) {
		if err != nil {
			return s, nil, false, err
		}
		var part []json.RawMessage
		if err := jsonstrict.Decode(b, &part); err != nil {
			return s, nil, false, err
		}
		all = append(all, part...)
	}
	if s.FindingCount < 0 {
		return s, nil, false, fmt.Errorf("monitor scan %s finding count is negative: %d", scanID, s.FindingCount)
	}
	if len(all) != s.FindingCount {
		return s, nil, false, fmt.Errorf("monitor scan %s finding count mismatch: chunks=%d summary=%d", scanID, len(all), s.FindingCount)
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
	return queryAll(t.tx, func(r rowScanner) (port.MetricPoint, error) {
		var p port.MetricPoint
		err := r.Scan(&p.ServiceID, &p.Metric, &p.At, &p.Value)
		return p, err
	}, q, args...)
}
