package sqlite

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func (t *txn) GetACMEAccount(dir string) (port.ACMEAccount, error) {
	a, ok, err := queryOne(t.tx, func(r rowScanner) (port.ACMEAccount, error) {
		a := port.ACMEAccount{Directory: dir}
		err := r.Scan(&a.KID, &a.Sealed, &a.CreatedAt)
		return a, err
	}, "SELECT kid, sealed, created_at FROM acme_accounts WHERE directory=?", dir)
	if err != nil {
		return a, err
	}
	if !ok {
		return port.ACMEAccount{Directory: dir}, fault.User(fault.NotFound, "err.detail.host.no_acme_account_for", map[string]string{"value": fmt.Sprint(dir)}, "no ACME account for %s", dir)
	}
	return a, nil
}

func (t *txn) PutACMEAccount(a port.ACMEAccount) error {
	_, err := t.tx.Exec(`INSERT INTO acme_accounts(directory, kid, sealed, created_at) VALUES(?,?,?,?)
		ON CONFLICT(directory) DO UPDATE SET kid=excluded.kid, sealed=excluded.sealed, created_at=excluded.created_at`, a.Directory, a.KID, a.Sealed, a.CreatedAt)
	return err
}

func (t *txn) DeleteACMEAccount(dir string) error {
	_, err := t.tx.Exec(`DELETE FROM acme_accounts WHERE directory=?`, dir)
	return err
}
