package sqlite

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/cert"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

const certCols = `name, source, domains, issuer, not_before, not_after, fingerprint, chain, notified_for, renew_after`

func scanCert(row interface{ Scan(...any) error }) (cert.Cert, error) {
	var c cert.Cert
	var domains string
	if err := row.Scan(&c.Name, &c.Source, &domains, &c.Issuer, &c.NotBefore, &c.NotAfter, &c.Fingerprint, &c.Chain, &c.NotifiedFor, &c.RenewAfter); err != nil {
		return c, err
	}
	return c, jsonstrict.Decode([]byte(domains), &c.Domains)
}

func (t *txn) ListCerts() ([]cert.Cert, error) {
	rows, err := t.tx.Query(`SELECT ` + certCols + ` FROM certs ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []cert.Cert
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (t *txn) GetCert(name string) (cert.Cert, error) {
	c, err := scanCert(t.tx.QueryRow(`SELECT `+certCols+` FROM certs WHERE name=?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return cert.Cert{}, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "certificate", "name": fmt.Sprint(name)}, "certificate %s not found", name)
	}
	return c, err
}

func (t *txn) PutCert(c cert.Cert, at int64) error {
	d, err := json.Marshal(c.Domains)
	if err != nil {
		return err
	}
	_, err = t.tx.Exec(`INSERT INTO certs(`+certCols+`, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET source=excluded.source, domains=excluded.domains, issuer=excluded.issuer,
		not_before=excluded.not_before, not_after=excluded.not_after, fingerprint=excluded.fingerprint, chain=excluded.chain,
		notified_for=excluded.notified_for, renew_after=excluded.renew_after, updated_at=excluded.updated_at`,
		c.Name, c.Source, string(d), c.Issuer, c.NotBefore, c.NotAfter, c.Fingerprint, c.Chain, c.NotifiedFor, c.RenewAfter, at)
	return err
}

func (t *txn) DeleteCert(name string) error {
	res, err := t.tx.Exec(`DELETE FROM certs WHERE name=?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "certificate", "name": fmt.Sprint(name)}, "certificate %s not found", name)
	}
	return nil
}
