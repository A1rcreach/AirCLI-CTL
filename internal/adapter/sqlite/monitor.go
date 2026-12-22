package sqlite

import (
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (t *txn) PutItems(items []monitor.Item, now int64, full bool) error {
	for _, it := range items {
		svcs, err := json.Marshal(nonNilStrings(it.Services))
		if err != nil {
			return err
		}
		if _, err := t.exec(`INSERT INTO fs_items(path,root,grp,name,category,rule,services,object,severity,truncated,uid,gid,mode,is_dir,first_seen,last_seen,gone_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)
			ON CONFLICT(path) DO UPDATE SET root=excluded.root, grp=excluded.grp, name=excluded.name, category=excluded.category,
			  rule=excluded.rule, services=excluded.services, object=excluded.object, severity=excluded.severity, truncated=excluded.truncated,
			  uid=excluded.uid, gid=excluded.gid, mode=excluded.mode, is_dir=excluded.is_dir,
			  first_seen=CASE WHEN fs_items.gone_at<>0 THEN excluded.first_seen ELSE fs_items.first_seen END,
			  last_seen=excluded.last_seen, gone_at=0`,
			it.Path, it.Root, it.Group, it.Name, string(it.Category), it.Rule, string(svcs), it.Object, it.Severity, b2i(it.Truncated),
			it.UID, it.GID, it.Mode, b2i(it.IsDir), now, now); err != nil {
			return err
		}
	}
	if full {
		_, err := t.exec(`UPDATE fs_items SET gone_at=? WHERE gone_at=0 AND last_seen<?`, now, now)
		return err
	}
	return nil
}

func (t *txn) ListItems(includeGone bool) ([]port.StoredItem, error) {
	q := `SELECT path,root,grp,name,category,rule,services,object,severity,truncated,uid,gid,mode,is_dir,first_seen,last_seen,gone_at FROM fs_items`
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
		var cat, svcs string
		var dir, trunc int
		if err := rows.Scan(&it.Path, &it.Root, &it.Group, &it.Name, &cat, &it.Rule, &svcs, &it.Object, &it.Severity, &trunc,
			&it.UID, &it.GID, &it.Mode, &dir, &it.FirstSeen, &it.LastSeen, &it.GoneAt); err != nil {
			return nil, err
		}
		if err := jsonstrict.Decode([]byte(svcs), &it.Services); err != nil {
			return nil, err
		}
		it.Category, it.IsDir, it.Truncated = monitor.Category(cat), dir == 1, trunc == 1
		out = append(out, it)
	}
	return out, rows.Err()
}

func (t *txn) AddScan(s port.MonitorScan) (int64, error) {
	r, err := t.tx.Exec(`INSERT INTO fs_scans(mode,started_at,finished_at,complete,entries,findings,error) VALUES(?,?,?,?,?,?,?)`,
		s.Mode, s.StartedAt, s.Finished, b2i(s.Complete), s.Entries, s.Findings, s.Error)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func (t *txn) LastScans(mode string, n int) ([]port.MonitorScan, error) {
	rows, err := t.tx.Query(`SELECT id,mode,started_at,finished_at,complete,entries,findings,error FROM fs_scans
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
