package sqlite

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func (t *txn) GetACMEAccount(dir string) (port.ACMEAccount, error) {
	a := port.ACMEAccount{Directory: dir}
	err := t.tx.QueryRow(`SELECT kid, sealed, created_at FROM acme_accounts WHERE directory=?`, dir).Scan(&a.KID, &a.Sealed, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return a, fault.User(fault.NotFound, "err.detail.host.no_acme_account_for", map[string]string{"value": fmt.Sprint(dir)}, "no ACME account for %s", dir)
	}
	return a, err
}

func (t *txn) PutACMEAccount(a port.ACMEAccount) error {
	_, err := t.tx.Exec(`INSERT INTO acme_accounts(directory, kid, sealed, created_at) VALUES(?,?,?,?)
		ON CONFLICT(directory) DO UPDATE SET kid=excluded.kid, sealed=excluded.sealed, created_at=excluded.created_at`, a.Directory, a.KID, a.Sealed, a.CreatedAt)
	return err
}
