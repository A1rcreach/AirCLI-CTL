package sqlite

import (
	"database/sql"
	"errors"
)

func (t *txn) GetMeta(key string) (string, error) {
	var v string
	err := t.tx.QueryRow("SELECT value FROM meta WHERE key=?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (t *txn) PutMeta(key, value string) error {
	_, err := t.exec("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)
	return err
}
