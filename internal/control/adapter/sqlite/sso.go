package sqlite

import (
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/sso"
)

func (t *txn) SSOAccountGet(username string) (sso.Account, bool, error) {
	var a sso.Account
	var groupsJSON string
	var disabled int
	err := t.tx.QueryRow(`SELECT username,display_name,email,groups,password_hash,disabled,created_at,updated_at FROM sso_accounts WHERE username=?`, username).
		Scan(&a.Username, &a.DisplayName, &a.Email, &groupsJSON, &a.PasswordHash, &disabled, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return sso.Account{}, false, nil
	}
	if err != nil {
		return sso.Account{}, false, err
	}
	a.Disabled = disabled != 0
	if err := json.Unmarshal([]byte(groupsJSON), &a.Groups); err != nil {
		return sso.Account{}, false, err
	}
	return a, true, nil
}

func (t *txn) SSOAccountPut(a sso.Account) error {
	groupsJSON, _ := json.Marshal(append([]string{}, a.Groups...))
	disabled := 0
	if a.Disabled {
		disabled = 1
	}
	_, err := t.exec(`INSERT INTO sso_accounts(username,display_name,email,groups,password_hash,disabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)
  ON CONFLICT(username) DO UPDATE SET display_name=excluded.display_name, email=excluded.email, groups=excluded.groups,
  password_hash=excluded.password_hash, disabled=excluded.disabled, updated_at=excluded.updated_at`,
		a.Username, a.DisplayName, a.Email, string(groupsJSON), a.PasswordHash, disabled, a.CreatedAt, a.UpdatedAt)
	return err
}

func (t *txn) SSOAccountList() ([]sso.Account, error) {
	rows, err := t.tx.Query(`SELECT username,display_name,email,groups,password_hash,disabled,created_at,updated_at FROM sso_accounts ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []sso.Account{}
	for rows.Next() {
		var a sso.Account
		var groupsJSON string
		var disabled int
		if err := rows.Scan(&a.Username, &a.DisplayName, &a.Email, &groupsJSON, &a.PasswordHash, &disabled, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		a.Disabled = disabled != 0
		if err := json.Unmarshal([]byte(groupsJSON), &a.Groups); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (t *txn) SSOAccountDelete(username string) error {
	_, err := t.exec(`DELETE FROM sso_accounts WHERE username=?`, username)
	return err
}

func (t *txn) SSOSessionGet(idHash string) (sso.Session, bool, error) {
	var s sso.Session
	var groupsJSON string
	err := t.tx.QueryRow(`SELECT id_hash,username,groups,expires_at,created_at FROM sso_sessions WHERE id_hash=?`, idHash).
		Scan(&s.IDHash, &s.Username, &groupsJSON, &s.ExpiresAt, &s.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return sso.Session{}, false, nil
	}
	if err != nil {
		return sso.Session{}, false, err
	}
	if err := json.Unmarshal([]byte(groupsJSON), &s.Groups); err != nil {
		return sso.Session{}, false, err
	}
	return s, true, nil
}

func (t *txn) SSOSessionPut(s sso.Session) error {
	groupsJSON, _ := json.Marshal(append([]string{}, s.Groups...))
	_, err := t.exec(`INSERT INTO sso_sessions(id_hash,username,groups,expires_at,created_at) VALUES(?,?,?,?,?)
  ON CONFLICT(id_hash) DO UPDATE SET groups=excluded.groups, expires_at=excluded.expires_at`,
		s.IDHash, s.Username, string(groupsJSON), s.ExpiresAt, s.CreatedAt)
	return err
}

func (t *txn) SSOSessionDelete(idHash string) error {
	_, err := t.exec(`DELETE FROM sso_sessions WHERE id_hash=?`, idHash)
	return err
}

func (t *txn) SSOSessionSweep(now int64) (int64, error) {
	return t.exec(`DELETE FROM sso_sessions WHERE expires_at <= ?`, now)
}

func (t *txn) SSOKeyGet() (pub, privSealed []byte, ok bool, err error) {
	err = t.tx.QueryRow(`SELECT pub, priv_sealed FROM sso_keys WHERE id='ticket'`).Scan(&pub, &privSealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	return pub, privSealed, true, nil
}

func (t *txn) SSOKeyPut(pub, privSealed []byte) error {
	_, err := t.exec(`INSERT INTO sso_keys(id,pub,priv_sealed) VALUES('ticket',?,?)
  ON CONFLICT(id) DO UPDATE SET pub=excluded.pub, priv_sealed=excluded.priv_sealed`, pub, privSealed)
	return err
}
