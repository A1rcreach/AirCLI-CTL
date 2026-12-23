package sqlite

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

const keyCols = `host_user,fingerprint,name,public_key,status,added_by,created_at,updated_at`

func scanKey(sc rowScanner) (port.SSHKey, error) {
	var k port.SSHKey
	err := sc.Scan(&k.User, &k.Fingerprint, &k.Name, &k.PublicKey, &k.Status, &k.AddedBy, &k.CreatedAt, &k.UpdatedAt)
	return k, err
}

func (t *txn) ListKeys(user string) ([]port.SSHKey, error) {
	return queryAll(t.tx, scanKey, `SELECT `+keyCols+` FROM sshkeys WHERE host_user=? ORDER BY created_at, fingerprint`, user)
}

func (t *txn) GetKey(user, fp string) (port.SSHKey, error) {
	k, ok, err := queryOne(t.tx, scanKey, `SELECT `+keyCols+` FROM sshkeys WHERE host_user=? AND fingerprint=?`, user, fp)
	if err != nil {
		return k, err
	}
	if !ok {
		return k, fault.User(fault.NotFound, "err.detail.host.no_such_key", nil, "no such key")
	}
	return k, nil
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
