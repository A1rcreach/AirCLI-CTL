package sqlite

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// MasterKeyID implements port.SealedRepo (recorded when the schema was
// created, Open).
func (t *txn) MasterKeyID() (string, error) {
	var v string
	err := t.tx.QueryRow(`SELECT value FROM meta WHERE key='master_key_id'`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// PutMasterKeyID implements port.SealedRepo.
func (t *txn) PutMasterKeyID(id string) error {
	_, err := t.tx.Exec(`INSERT INTO meta(key,value) VALUES('master_key_id',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, id)
	return err
}

// InstallationID implements port.SealedRepo and port.BackupRepo.
func (t *txn) InstallationID() (string, error) {
	var v string
	err := t.tx.QueryRow(`SELECT value FROM meta WHERE key='installation_id'`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// PutInstallationID implements port.SealedRepo.
func (t *txn) PutInstallationID(id string) error {
	_, err := t.tx.Exec(`INSERT INTO meta(key,value) VALUES('installation_id',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, id)
	return err
}

// purposeExpr is the SQL expression of a column's binding purpose.
func purposeExpr(c port.SealedColumn) string {
	if c.PurposeColumn != "" {
		return c.PurposeColumn
	}
	return "'" + c.Purpose + "'"
}

// SealedRecords implements port.SealedRepo over port.SealedColumns (the
// identifiers come from that registry, never from input).
func (t *txn) SealedRecords() ([]port.SealedRecord, error) {
	var out []port.SealedRecord
	for _, c := range port.SealedColumns {
		rows, err := t.tx.Query(fmt.Sprintf("SELECT %s, %s, %s FROM %s WHERE %s IS NOT NULL ORDER BY %s", c.Key, purposeExpr(c), c.Column, c.Table, c.Column, c.Key))
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			// the table comes from the registry itself (archtest rule sealed
			// checks the literal bindings of the code that seals)
			var r port.SealedRecord
			r.Binding.Table, r.Column = c.Table, c.Column
			if err := rows.Scan(&r.Binding.Row, &r.Binding.Purpose, &r.Sealed); err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// PutSealed implements port.SealedRepo.
func (t *txn) PutSealed(r port.SealedRecord) error {
	for _, c := range port.SealedColumns {
		if c.Table != r.Binding.Table || c.Column != r.Column {
			continue
		}
		res, err := t.tx.Exec(fmt.Sprintf("UPDATE %s SET %s=? WHERE %s=?", c.Table, c.Column, c.Key), r.Sealed, r.Binding.Row)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("sealed row %s/%s not found", r.Binding.Table, r.Binding.Row)
		}
		return nil
	}
	return fmt.Errorf("%s.%s is not a sealed column", r.Binding.Table, r.Column)
}
