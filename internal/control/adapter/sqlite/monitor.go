package sqlite

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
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
