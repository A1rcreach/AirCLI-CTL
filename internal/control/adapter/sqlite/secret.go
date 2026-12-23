package sqlite

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

const secretCols = `name,current,revision,note,created_by,created_at,rotated_at`

func scanSecret(sc rowScanner) (port.SecretMeta, error) {
	var m port.SecretMeta
	err := sc.Scan(&m.Name, &m.Current, &m.Revision, &m.Note, &m.CreatedBy, &m.CreatedAt, &m.RotatedAt)
	return m, err
}

func (t *txn) GetSecret(name string) (port.SecretMeta, error) {
	m, ok, err := queryOne(t.tx, scanSecret, `SELECT `+secretCols+` FROM secrets WHERE name=?`, name)
	if err != nil {
		return m, err
	}
	if !ok {
		return m, fault.NotFound
	}
	return m, nil
}

func (t *txn) ListSecrets() ([]port.SecretMeta, error) {
	return queryAll(t.tx, scanSecret, `SELECT `+secretCols+` FROM secrets ORDER BY name`)
}

func (t *txn) PutSecret(m port.SecretMeta, expect int64) error {
	if expect == 0 {
		if _, err := t.exec(`INSERT INTO secrets(`+secretCols+`) VALUES(?,?,?,?,?,?,?)`, m.Name, m.Current, 1, m.Note, m.CreatedBy, m.CreatedAt, m.RotatedAt); err != nil {
			if isUniqueConstraint(err) {
				return fmt.Errorf("%w: secret %s exists", fault.Conflict, m.Name)
			}
			return err
		}
		return nil
	}
	n, err := t.exec(`UPDATE secrets SET current=?,revision=?,note=?,rotated_at=? WHERE name=? AND revision=?`, m.Current, expect+1, m.Note, m.RotatedAt, m.Name, expect)
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%w: secret %s changed", fault.Conflict, m.Name)
	}
	return nil
}

func (t *txn) DeleteSecret(name string, expect int64) error {
	n, err := t.exec(`DELETE FROM secrets WHERE name=? AND revision=?`, name, expect)
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%w: secret %s changed", fault.Conflict, name)
	}
	return nil
}

func (t *txn) PutVersion(v port.SecretVersion) error {
	_, err := t.exec(`INSERT INTO secret_versions(name,version,state,created_at) VALUES(?,?,?,?)
		ON CONFLICT(name,version) DO UPDATE SET state=excluded.state`, v.Name, v.Version, v.State, v.CreatedAt)
	return err
}

func (t *txn) ListVersions(name string) ([]port.SecretVersion, error) {
	return queryAll(t.tx, func(r rowScanner) (port.SecretVersion, error) {
		var v port.SecretVersion
		err := r.Scan(&v.Name, &v.Version, &v.State, &v.CreatedAt)
		return v, err
	}, `SELECT name,version,state,created_at FROM secret_versions WHERE name=? ORDER BY version`, name)
}

func (t *txn) Bindings(name string) ([]port.SecretBinding, error) {
	return queryAll(t.tx, func(r rowScanner) (port.SecretBinding, error) {
		var b port.SecretBinding
		err := r.Scan(&b.Secret, &b.Service, &b.Credential, &b.Delivered)
		return b, err
	}, `SELECT secret,service,credential,delivered FROM secret_bindings WHERE secret=? ORDER BY service,credential`, name)
}

func (t *txn) PutRedelivery(r port.Redelivery) error {
	_, err := t.tx.Exec(`INSERT INTO secret_redeliveries(secret,service,version,created_at) VALUES(?,?,?,?) ON CONFLICT(secret,service) DO UPDATE SET version=excluded.version`, r.Secret, r.Service, r.Version, r.CreatedAt)
	return err
}

func (t *txn) DeleteRedelivery(r port.Redelivery) error {
	_, err := t.tx.Exec(`DELETE FROM secret_redeliveries WHERE secret=? AND service=? AND version=?`, r.Secret, r.Service, r.Version)
	return err
}

func (t *txn) ListRedeliveries() ([]port.Redelivery, error) {
	return queryAll(t.tx, func(r rowScanner) (port.Redelivery, error) {
		var rd port.Redelivery
		err := r.Scan(&rd.Secret, &rd.Service, &rd.Version, &rd.CreatedAt)
		return rd, err
	}, `SELECT secret,service,version,created_at FROM secret_redeliveries ORDER BY created_at,secret,service`)
}
