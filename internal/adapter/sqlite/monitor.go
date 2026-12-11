package sqlite

import (
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (t *txn) PutItems(items []monitor.Item, now int64, full bool) error {
	for _, it := range items {
		if _, err := t.exec(`INSERT INTO monitor_items(path,kind,name,category,service,uid,gid,mode,is_dir,first_seen,last_seen,gone_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,0)
			ON CONFLICT(path) DO UPDATE SET kind=excluded.kind, name=excluded.name, category=excluded.category,
			  service=excluded.service, uid=excluded.uid, gid=excluded.gid, mode=excluded.mode, is_dir=excluded.is_dir,
			  first_seen=CASE WHEN monitor_items.gone_at<>0 THEN excluded.first_seen ELSE monitor_items.first_seen END,
			  last_seen=excluded.last_seen, gone_at=0`,
			it.Path, it.Kind, it.Name, string(it.Category), it.Service, it.UID, it.GID, it.Mode, b2i(it.IsDir), now, now); err != nil {
			return err
		}
	}
	if full {
		_, err := t.exec(`UPDATE monitor_items SET gone_at=? WHERE gone_at=0 AND last_seen<?`, now, now)
		return err
	}
	return nil
}

func (t *txn) ListItems(includeGone bool) ([]port.StoredItem, error) {
	q := `SELECT path,kind,name,category,service,uid,gid,mode,is_dir,first_seen,last_seen,gone_at FROM monitor_items`
	if !includeGone {
		q += ` WHERE gone_at=0`
	}
	rows, err := t.tx.Query(q + ` ORDER BY path`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.StoredItem
	for rows.Next() {
		var it port.StoredItem
		var cat string
		var dir int
		if err := rows.Scan(&it.Path, &it.Kind, &it.Name, &cat, &it.Service, &it.UID, &it.GID, &it.Mode, &dir,
			&it.FirstSeen, &it.LastSeen, &it.GoneAt); err != nil {
			return nil, err
		}
		it.Category, it.IsDir = monitor.Category(cat), dir == 1
		out = append(out, it)
	}
	return out, rows.Err()
}

func (t *txn) PutFinding(f monitor.Finding, now int64) (bool, error) {
	n, err := t.exec(`UPDATE monitor_findings SET last_seen=?, severity=?, declared=?, detail=? WHERE key=? AND resolved_at=0`,
		now, f.Severity, b2i(f.Declared), f.Detail, f.Key)
	if err != nil || n > 0 {
		return false, err
	}
	_, err = t.exec(`INSERT INTO monitor_findings(key,kind,subject,detail,severity,declared,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?)`,
		f.Key, string(f.Kind), f.Subject, f.Detail, f.Severity, b2i(f.Declared), now, now)
	return err == nil, err
}

func (t *txn) ResolveFindings(cutoff, now int64, kinds []monitor.FindingKind) (int, error) {
	q := `UPDATE monitor_findings SET resolved_at=? WHERE resolved_at=0 AND last_seen<?`
	args := []any{now, cutoff}
	if kinds != nil {
		if len(kinds) == 0 {
			return 0, nil
		}
		q += ` AND kind IN (?` + strings.Repeat(",?", len(kinds)-1) + `)`
		for _, k := range kinds {
			args = append(args, string(k))
		}
	}
	n, err := t.exec(q, args...)
	return int(n), err
}

func (t *txn) ListFindings(openOnly bool) ([]port.StoredFinding, error) {
	q := `SELECT id,key,kind,subject,detail,severity,declared,first_seen,last_seen,resolved_at FROM monitor_findings`
	if openOnly {
		q += ` WHERE resolved_at=0`
	}
	rows, err := t.tx.Query(q + ` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.StoredFinding
	for rows.Next() {
		var f port.StoredFinding
		var kind string
		var decl int
		if err := rows.Scan(&f.ID, &f.Key, &kind, &f.Subject, &f.Detail, &f.Severity, &decl, &f.FirstSeen, &f.LastSeen, &f.ResolvedAt); err != nil {
			return nil, err
		}
		f.Kind, f.Declared = monitor.FindingKind(kind), decl == 1
		out = append(out, f)
	}
	return out, rows.Err()
}

func (t *txn) AddScan(s port.MonitorScan) (int64, error) {
	r, err := t.tx.Exec(`INSERT INTO monitor_scans(mode,started_at,finished_at,complete,entries,findings,error) VALUES(?,?,?,?,?,?,?)`,
		s.Mode, s.StartedAt, s.Finished, b2i(s.Complete), s.Entries, s.Findings, s.Error)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func (t *txn) LastScans(mode string, n int) ([]port.MonitorScan, error) {
	rows, err := t.tx.Query(`SELECT id,mode,started_at,finished_at,complete,entries,findings,error FROM monitor_scans
		WHERE mode=? ORDER BY id DESC LIMIT ?`, mode, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.MonitorScan
	for rows.Next() {
		var s port.MonitorScan
		var c int
		if err := rows.Scan(&s.ID, &s.Mode, &s.StartedAt, &s.Finished, &c, &s.Entries, &s.Findings, &s.Error); err != nil {
			return nil, err
		}
		s.Complete = c == 1
		out = append(out, s)
	}
	return out, rows.Err()
}
