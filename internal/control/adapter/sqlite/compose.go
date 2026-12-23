package sqlite

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func (t *txn) ComposeVersions(service string) ([]port.ComposeVersion, error) {
	out, err := queryAll(t.tx, func(r rowScanner) (port.ComposeVersion, error) {
		var v port.ComposeVersion
		err := r.Scan(&v.Service, &v.Version, &v.Path, &v.Size, &v.SHA256, &v.Source, &v.Author, &v.Note, &v.CreatedAt)
		return v, err
	}, `SELECT service,version,path,length(CAST(text AS BLOB)),sha256,source,author,note,created_at FROM compose_versions WHERE service=? ORDER BY version DESC`, service)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return []port.ComposeVersion{}, nil
	}
	return out, nil
}

func (t *txn) ComposeVersion(service string, version int) (port.ComposeVersion, error) {
	q := `SELECT service,version,path,text,sha256,source,author,note,created_at FROM compose_versions WHERE service=? AND version=?`
	args := []any{service, version}
	if version == 0 {
		q = `SELECT service,version,path,text,sha256,source,author,note,created_at FROM compose_versions WHERE service=? ORDER BY version DESC LIMIT 1`
		args = args[:1]
	}
	v, ok, err := queryOne(t.tx, func(r rowScanner) (port.ComposeVersion, error) {
		var v port.ComposeVersion
		err := r.Scan(&v.Service, &v.Version, &v.Path, &v.Text, &v.SHA256, &v.Source, &v.Author, &v.Note, &v.CreatedAt)
		v.Size = len(v.Text)
		return v, err
	}, q, args...)
	if err != nil {
		return v, err
	}
	if !ok {
		return v, fmt.Errorf("%w: service %s has no compose version %d", fault.NotFound, service, version)
	}
	return v, nil
}

func (t *txn) AddComposeVersion(v port.ComposeVersion) (int, error) {
	var n int
	if err := t.tx.QueryRow(`SELECT COALESCE(MAX(version),0)+1 FROM compose_versions WHERE service=?`, v.Service).Scan(&n); err != nil {
		return 0, err
	}
	if _, err := t.exec(`INSERT INTO compose_versions(service,version,path,text,sha256,source,author,note,created_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		v.Service, n, v.Path, v.Text, v.SHA256, v.Source, v.Author, v.Note, v.CreatedAt); err != nil {
		return 0, err
	}
	return n, nil
}
