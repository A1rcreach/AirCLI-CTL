package sqlite

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/cfgver"
)

func requireDomain(d string) error {
	if _, ok := cfgver.ParseDomain(d); !ok {
		return fault.User(fault.Invalid, "err.detail.config.unsupported_domain", map[string]string{"domain": d}, "unsupported config version domain %q", d)
	}
	return nil
}

func (t *txn) ListConfigVersions(domain, target string, f port.ConfigVersionFilter) (port.ConfigVersionPage, error) {
	if err := requireDomain(domain); err != nil {
		return port.ConfigVersionPage{}, err
	}
	limit := cfgver.ClampLimit(f.Limit)

	countQ := "SELECT COUNT(*) FROM config_versions WHERE domain=? AND target=?"
	countArgs := []any{domain, target}
	if f.Path != "" {
		countQ += " AND path=?"
		countArgs = append(countArgs, f.Path)
	}
	var total int
	if err := t.tx.QueryRow(countQ, countArgs...).Scan(&total); err != nil {
		return port.ConfigVersionPage{}, err
	}

	q := "SELECT domain,target,revision,path,length(CAST(text AS BLOB)),sha256,source,author,note,created_at FROM config_versions WHERE domain=? AND target=?"
	args := []any{domain, target}
	if f.Path != "" {
		q += " AND path=?"
		args = append(args, f.Path)
	}
	if f.BeforeRevision > 0 {
		q += " AND revision < ?"
		args = append(args, f.BeforeRevision)
	}
	q += " ORDER BY revision DESC LIMIT ?"
	args = append(args, limit+1)

	rows, err := queryAll(t.tx, func(r rowScanner) (port.ConfigVersion, error) {
		var v port.ConfigVersion
		err := r.Scan(&v.Domain, &v.Target, &v.Revision, &v.Path, &v.Size, &v.SHA256, &v.Source, &v.Author, &v.Note, &v.CreatedAt)
		return v, err
	}, q, args...)
	if err != nil {
		return port.ConfigVersionPage{}, err
	}
	hasMore := false
	nextBefore := 0
	if len(rows) > limit {
		hasMore = true
		rows = rows[:limit]
		nextBefore = rows[len(rows)-1].Revision
	}
	if rows == nil {
		rows = []port.ConfigVersion{}
	}
	return port.ConfigVersionPage{
		Versions:   rows,
		Total:      total,
		HasMore:    hasMore,
		NextBefore: nextBefore,
	}, nil
}

func (t *txn) GetConfigVersion(domain, target string, revision int) (port.ConfigVersion, error) {
	if err := requireDomain(domain); err != nil {
		return port.ConfigVersion{}, err
	}
	q := "SELECT domain,target,revision,path,text,sha256,source,author,note,created_at FROM config_versions WHERE domain=? AND target=? AND revision=?"
	args := []any{domain, target, revision}
	if revision == 0 {
		q = "SELECT domain,target,revision,path,text,sha256,source,author,note,created_at FROM config_versions WHERE domain=? AND target=? ORDER BY revision DESC LIMIT 1"
		args = args[:2]
	}
	v, ok, err := queryOne(t.tx, func(r rowScanner) (port.ConfigVersion, error) {
		var v port.ConfigVersion
		err := r.Scan(&v.Domain, &v.Target, &v.Revision, &v.Path, &v.Text, &v.SHA256, &v.Source, &v.Author, &v.Note, &v.CreatedAt)
		v.Size = len(v.Text)
		return v, err
	}, q, args...)
	if err != nil {
		return v, err
	}
	if !ok {
		return v, fmt.Errorf("%w: %s %s has no config version %d", fault.NotFound, domain, target, revision)
	}
	return v, nil
}

func (t *txn) LatestConfigVersion(domain, target, path string) (port.ConfigVersion, bool, error) {
	if err := requireDomain(domain); err != nil {
		return port.ConfigVersion{}, false, err
	}
	q := "SELECT domain,target,revision,path,text,sha256,source,author,note,created_at FROM config_versions WHERE domain=? AND target=?"
	args := []any{domain, target}
	if path != "" {
		q += " AND path=?"
		args = append(args, path)
	}
	q += " ORDER BY revision DESC LIMIT 1"
	v, ok, err := queryOne(t.tx, func(r rowScanner) (port.ConfigVersion, error) {
		var v port.ConfigVersion
		err := r.Scan(&v.Domain, &v.Target, &v.Revision, &v.Path, &v.Text, &v.SHA256, &v.Source, &v.Author, &v.Note, &v.CreatedAt)
		v.Size = len(v.Text)
		return v, err
	}, q, args...)
	return v, ok, err
}

func (t *txn) AddConfigVersion(v port.ConfigVersion) (int, error) {
	if err := requireDomain(v.Domain); err != nil {
		return 0, err
	}
	var n int
	if err := t.tx.QueryRow("SELECT COALESCE(MAX(revision),0)+1 FROM config_versions WHERE domain=? AND target=?", v.Domain, v.Target).Scan(&n); err != nil {
		return 0, err
	}
	if _, err := t.exec("INSERT INTO config_versions(domain,target,revision,path,text,sha256,source,author,note,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
		v.Domain, v.Target, n, v.Path, v.Text, v.SHA256, v.Source, v.Author, v.Note, v.CreatedAt); err != nil {
		return 0, err
	}
	return n, nil
}
