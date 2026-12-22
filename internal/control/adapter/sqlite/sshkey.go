package sqlite

import (
	"database/sql"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

const keyCols = `host_user,fingerprint,name,public_key,status,added_by,created_at,updated_at`

func scanKey(sc interface{ Scan(...any) error }) (port.SSHKey, error) {
	var k port.SSHKey
	err := sc.Scan(&k.User, &k.Fingerprint, &k.Name, &k.PublicKey, &k.Status, &k.AddedBy, &k.CreatedAt, &k.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return k, fault.User(fault.NotFound, "err.detail.host.no_such_key", nil, "no such key")
	}
	return k, err
}

func (t *txn) ListKeys(user string) ([]port.SSHKey, error) {
	rows, err := t.tx.Query(`SELECT `+keyCols+` FROM sshkeys WHERE host_user=? ORDER BY created_at, fingerprint`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.SSHKey
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (t *txn) GetKey(user, fp string) (port.SSHKey, error) {
	return scanKey(t.tx.QueryRow(`SELECT `+keyCols+` FROM sshkeys WHERE host_user=? AND fingerprint=?`, user, fp))
}

func (t *txn) PutKey(k port.SSHKey) error {
	_, err := t.exec(`INSERT INTO sshkeys(`+keyCols+`) VALUES(?,?,?,?,?,?,?,?)
ON CONFLICT(host_user,fingerprint) DO UPDATE SET name=excluded.name,public_key=excluded.public_key,status=excluded.status,added_by=excluded.added_by,updated_at=excluded.updated_at`,
		k.User, k.Fingerprint, k.Name, k.PublicKey, k.Status, k.AddedBy, k.CreatedAt, k.UpdatedAt)
	return err
}

func (t *txn) DeleteKeys(user string) error {
	_, err := t.exec(`DELETE FROM sshkeys WHERE host_user=?`, user)
	return err
}
