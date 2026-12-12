package sqlite

import (
	"database/sql"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func (t *txn) ListHostAccounts() ([]port.HostAccount, error) {
	rows, err := t.tx.Query("SELECT name,kind,created_at FROM host_users ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.HostAccount
	for rows.Next() {
		var a port.HostAccount
		if err := rows.Scan(&a.Name, &a.Kind, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (t *txn) GetHostAccount(name string) (port.HostAccount, error) {
	var a port.HostAccount
	err := t.tx.QueryRow("SELECT name,kind,created_at FROM host_users WHERE name=?", name).Scan(&a.Name, &a.Kind, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return a, fault.NotFound
	}
	return a, err
}

func (t *txn) PutHostAccount(a port.HostAccount) error {
	_, err := t.tx.Exec("INSERT INTO host_users(name,kind,created_at) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET kind=excluded.kind", a.Name, a.Kind, a.CreatedAt)
	return err
}

func (t *txn) DeleteHostAccount(name string) error {
	_, err := t.tx.Exec("DELETE FROM host_users WHERE name=?", name)
	return err
}

func (t *txn) ListHostGroups() ([]string, error) {
	rows, err := t.tx.Query("SELECT name FROM host_groups ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (t *txn) HasHostGroup(name string) (bool, error) {
	var n int
	err := t.tx.QueryRow("SELECT count(*) FROM host_groups WHERE name=?", name).Scan(&n)
	return n > 0, err
}

func (t *txn) AddHostGroup(name string, at int64) error {
	_, err := t.tx.Exec("INSERT INTO host_groups(name,created_at) VALUES(?,?) ON CONFLICT(name) DO NOTHING", name, at)
	return err
}

func (t *txn) RemoveHostGroup(name string) error {
	_, err := t.tx.Exec("DELETE FROM host_groups WHERE name=?", name)
	return err
}
