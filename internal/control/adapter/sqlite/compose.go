package sqlite

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func (t *txn) ComposeVersions(service string) ([]port.ComposeVersion, error) {
	rows, err := t.tx.Query(`SELECT service,version,path,length(CAST(text AS BLOB)),sha256,source,author,note,created_at FROM compose_versions WHERE service=? ORDER BY version DESC`, service)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []port.ComposeVersion{}
	for rows.Next() {
		var v port.ComposeVersion
		if err := rows.Scan(&v.Service, &v.Version, &v.Path, &v.Size, &v.SHA256, &v.Source, &v.Author, &v.Note, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (t *txn) ComposeVersion(service string, version int) (port.ComposeVersion, error) {
	q := `SELECT service,version,path,text,sha256,source,author,note,created_at FROM compose_versions WHERE service=? AND version=?`
	args := []any{service, version}
	if version == 0 {
		q = `SELECT service,version,path,text,sha256,source,author,note,created_at FROM compose_versions WHERE service=? ORDER BY version DESC LIMIT 1`
		args = args[:1]
	}
	var v port.ComposeVersion
	err := t.tx.QueryRow(q, args...).Scan(&v.Service, &v.Version, &v.Path, &v.Text, &v.SHA256, &v.Source, &v.Author, &v.Note, &v.CreatedAt)
	v.Size = len(v.Text)
	if errors.Is(err, sql.ErrNoRows) {
		return v, fmt.Errorf("%w: service %s has no compose version %d", fault.NotFound, service, version)
	}
	return v, err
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
