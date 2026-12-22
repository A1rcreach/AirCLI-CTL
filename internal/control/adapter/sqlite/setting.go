package sqlite

import (
	"database/sql"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// ---- settings ----

func (t *txn) ListSystemSettings() ([]port.SystemSetting, error) {
	rows, err := t.tx.Query(`SELECT key,value,updated_by,updated_at FROM settings ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.SystemSetting
	for rows.Next() {
		var s port.SystemSetting
		if err := rows.Scan(&s.Key, &s.Value, &s.UpdatedBy, &s.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (t *txn) PutSystemSetting(s port.SystemSetting) error {
	_, err := t.exec(`INSERT INTO settings(key,value,updated_by,updated_at) VALUES(?,?,?,?)
  ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_by=excluded.updated_by, updated_at=excluded.updated_at`,
		s.Key, s.Value, s.UpdatedBy, s.UpdatedAt)
	return err
}

func (t *txn) UserSettings(account string) ([]port.UserSetting, int64, error) {
	var rev int64
	if err := t.tx.QueryRow(`SELECT settings_revision FROM identity_accounts WHERE account=?`, account).Scan(&rev); err != nil && err != sql.ErrNoRows {
		return nil, 0, err
	}
	rows, err := t.tx.Query(`SELECT key,value,updated_at FROM account_settings WHERE account=? ORDER BY key`, account)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []port.UserSetting
	for rows.Next() {
		var s port.UserSetting
		if err := rows.Scan(&s.Key, &s.Value, &s.UpdatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, s)
	}
	return out, rev, rows.Err()
}

func (t *txn) PutUserSetting(account string, s port.UserSetting) error {
	_, err := t.exec(`INSERT INTO account_settings(account,key,value,updated_at) VALUES(?,?,?,?)
  ON CONFLICT(account,key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		account, s.Key, s.Value, s.UpdatedAt)
	return err
}

func (t *txn) DeleteUserSettings(account string, keys []string) error {
	if len(keys) == 0 {
		_, err := t.exec(`DELETE FROM account_settings WHERE account=?`, account)
		return err
	}
	args := []any{account}
	for _, k := range keys {
		args = append(args, k)
	}
	_, err := t.exec(`DELETE FROM account_settings WHERE account=? AND key IN (`+strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")+")", args...)
	return err
}

func (t *txn) BumpSettingsRevision(account string) (int64, error) {
	var rev int64
	err := t.tx.QueryRow(`UPDATE identity_accounts SET settings_revision=settings_revision+1 WHERE account=? RETURNING settings_revision`, account).Scan(&rev)
	if err == sql.ErrNoRows {
		return 0, fault.User(fault.NotFound, "err.detail.identity.account_not_found", map[string]string{"account": fmt.Sprint(account)}, "account %s not found", account)
	}
	return rev, err
}

func (t *txn) ListSettingPolicies() ([]port.SettingLock, error) {
	rows, err := t.tx.Query(`SELECT key,lock,floor,updated_by,updated_at FROM setting_policies ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.SettingLock
	for rows.Next() {
		var p port.SettingLock
		var lock sql.NullString
		var floor sql.NullInt64
		if err := rows.Scan(&p.Key, &lock, &floor, &p.UpdatedBy, &p.UpdatedAt); err != nil {
			return nil, err
		}
		if lock.Valid {
			p.Lock = &lock.String
		}
		if floor.Valid {
			p.Floor = &floor.Int64
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (t *txn) PutSettingPolicy(p port.SettingLock) error {
	_, err := t.exec(`INSERT INTO setting_policies(key,lock,floor,updated_by,updated_at) VALUES(?,?,?,?,?)
  ON CONFLICT(key) DO UPDATE SET lock=excluded.lock, floor=excluded.floor, updated_by=excluded.updated_by, updated_at=excluded.updated_at`,
		p.Key, p.Lock, p.Floor, p.UpdatedBy, p.UpdatedAt)
	return err
}

func (t *txn) DeleteSettingPolicy(key string) (bool, error) {
	n, err := t.exec(`DELETE FROM setting_policies WHERE key=?`, key)
	return n > 0, err
}
