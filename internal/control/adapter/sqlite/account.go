package sqlite

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func scanHostAccount(r rowScanner) (port.HostAccount, error) {
	var a port.HostAccount
	err := r.Scan(&a.Name, &a.Kind, &a.CreatedAt)
	return a, err
}

func (t *txn) ListHostAccounts() ([]port.HostAccount, error) {
	return queryAll(t.tx, scanHostAccount, "SELECT name,kind,created_at FROM host_users ORDER BY name")
}

func (t *txn) GetHostAccount(name string) (port.HostAccount, error) {
	a, ok, err := queryOne(t.tx, scanHostAccount, "SELECT name,kind,created_at FROM host_users WHERE name=?", name)
	if err != nil {
		return a, err
	}
	if !ok {
		return a, fault.NotFound
	}
	return a, nil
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
	return queryAll(t.tx, scanScalar[string], "SELECT name FROM host_groups ORDER BY name")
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
