package sqlite

import (
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/sso"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

const ssoAccountCols = `username,display_name,email,groups,password_hash,disabled,failures,locked_until,created_at,updated_at`

func scanSSOAccount(r rowScanner) (sso.Account, error) {
	var a sso.Account
	var groupsJSON string
	var disabled int
	if err := r.Scan(&a.Username, &a.DisplayName, &a.Email, &groupsJSON, &a.PasswordHash, &disabled, &a.Failures, &a.LockedUntil, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return sso.Account{}, err
	}
	a.Disabled = disabled != 0
	if err := jsonstrict.Decode([]byte(groupsJSON), &a.Groups); err != nil {
		return sso.Account{}, err
	}
	return a, nil
}

func (t *txn) SSOAccountGet(username string) (sso.Account, bool, error) {
	return queryOne(t.tx, scanSSOAccount, `SELECT `+ssoAccountCols+` FROM sso_accounts WHERE username=?`, username)
}

func (t *txn) SSOAccountPut(a sso.Account) error {
	groupsJSON, _ := json.Marshal(append([]string{}, a.Groups...))
	disabled := 0
	if a.Disabled {
		disabled = 1
	}
	_, err := t.exec(`INSERT INTO sso_accounts(`+ssoAccountCols+`) VALUES(?,?,?,?,?,?,?,?,?,?)
  ON CONFLICT(username) DO UPDATE SET display_name=excluded.display_name, email=excluded.email, groups=excluded.groups,
  password_hash=excluded.password_hash, disabled=excluded.disabled, failures=excluded.failures, locked_until=excluded.locked_until, updated_at=excluded.updated_at`,
		a.Username, a.DisplayName, a.Email, string(groupsJSON), a.PasswordHash, disabled, a.Failures, a.LockedUntil, a.CreatedAt, a.UpdatedAt)
	return err
}

func (t *txn) SSOAccountList() ([]sso.Account, error) {
	out, err := queryAll(t.tx, scanSSOAccount, `SELECT `+ssoAccountCols+` FROM sso_accounts ORDER BY username`)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return []sso.Account{}, nil
	}
	return out, nil
}

func (t *txn) SSOAccountDelete(username string) error {
	_, err := t.exec(`DELETE FROM sso_accounts WHERE username=?`, username)
	return err
}

const ssoSessionCols = `id_hash,username,groups,expires_at,created_at`

func scanSSOSession(r rowScanner) (sso.Session, error) {
	var s sso.Session
	var groupsJSON string
	if err := r.Scan(&s.IDHash, &s.Username, &groupsJSON, &s.ExpiresAt, &s.CreatedAt); err != nil {
		return sso.Session{}, err
	}
	if err := jsonstrict.Decode([]byte(groupsJSON), &s.Groups); err != nil {
		return sso.Session{}, err
	}
	return s, nil
}

func (t *txn) SSOSessionGet(idHash string) (sso.Session, bool, error) {
	return queryOne(t.tx, scanSSOSession, `SELECT `+ssoSessionCols+` FROM sso_sessions WHERE id_hash=?`, idHash)
}

func (t *txn) SSOSessionPut(s sso.Session) error {
	groupsJSON, _ := json.Marshal(append([]string{}, s.Groups...))
	_, err := t.exec(`INSERT INTO sso_sessions(`+ssoSessionCols+`) VALUES(?,?,?,?,?)
  ON CONFLICT(id_hash) DO UPDATE SET groups=excluded.groups, expires_at=excluded.expires_at`,
		s.IDHash, s.Username, string(groupsJSON), s.ExpiresAt, s.CreatedAt)
	return err
}

func (t *txn) SSOSessionDelete(idHash string) error {
	_, err := t.exec(`DELETE FROM sso_sessions WHERE id_hash=?`, idHash)
	return err
}

func (t *txn) SSOSessionList() ([]sso.Session, error) {
	out, err := queryAll(t.tx, scanSSOSession, `SELECT `+ssoSessionCols+` FROM sso_sessions ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return []sso.Session{}, nil
	}
	return out, nil
}

func (t *txn) SSOSessionSweep(now int64) (int64, error) {
	return t.exec(`DELETE FROM sso_sessions WHERE expires_at <= ?`, now)
}

func (t *txn) SSOKeyList() ([]port.SSOKey, error) {
	out, err := queryAll(t.tx, func(r rowScanner) (port.SSOKey, error) {
		var k port.SSOKey
		err := r.Scan(&k.ID, &k.Pub, &k.PrivSealed, &k.CreatedAt, &k.RetiredAt)
		return k, err
	}, `SELECT id,pub,priv_sealed,created_at,retired_at FROM sso_keys ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return []port.SSOKey{}, nil
	}
	return out, nil
}

func (t *txn) SSOKeyPut(k port.SSOKey) error {
	_, err := t.exec(`INSERT INTO sso_keys(id,pub,priv_sealed,created_at,retired_at) VALUES(?,?,?,?,?)
  ON CONFLICT(id) DO UPDATE SET pub=excluded.pub, priv_sealed=excluded.priv_sealed, retired_at=excluded.retired_at`,
		k.ID, k.Pub, k.PrivSealed, k.CreatedAt, k.RetiredAt)
	return err
}

func (t *txn) SSOKeyRetire(id string, at int64) error {
	_, err := t.exec(`UPDATE sso_keys SET retired_at=? WHERE id=? AND retired_at=0`, at, id)
	return err
}

func (t *txn) SSOVerifyKeyReplaceAll(keys []port.SSOVerifyKey) error {
	if _, err := t.exec(`DELETE FROM sso_verify_keys`); err != nil {
		return err
	}
	for _, k := range keys {
		if _, err := t.exec(`INSERT INTO sso_verify_keys(id,pub,updated_at) VALUES(?,?,?)`, k.ID, k.Pub, k.UpdatedAt); err != nil {
			return err
		}
	}
	return nil
}

func (t *txn) SSOVerifyKeyList() ([]port.SSOVerifyKey, error) {
	out, err := queryAll(t.tx, func(r rowScanner) (port.SSOVerifyKey, error) {
		var k port.SSOVerifyKey
		err := r.Scan(&k.ID, &k.Pub, &k.UpdatedAt)
		return k, err
	}, `SELECT id,pub,updated_at FROM sso_verify_keys ORDER BY updated_at DESC, id`)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return []port.SSOVerifyKey{}, nil
	}
	return out, nil
}

// ---- sso: isolated OIDC provider ----

func (t *txn) ListSSOOIDCKeys() ([]port.SSOOIDCKey, error) {
	return queryAll(t.tx, func(r rowScanner) (port.SSOOIDCKey, error) {
		var k port.SSOOIDCKey
		err := r.Scan(&k.ID, &k.Alg, &k.Sealed, &k.Public, &k.CreatedAt, &k.RetiredAt)
		return k, err
	}, `SELECT id,alg,sealed,public,created_at,retired_at FROM sso_oidc_keys ORDER BY created_at,id`)
}

func (t *txn) PutSSOOIDCKey(k port.SSOOIDCKey) error {
	_, err := t.exec(`INSERT INTO sso_oidc_keys(id,alg,sealed,public,created_at,retired_at) VALUES(?,?,?,?,?,?)
  ON CONFLICT(id) DO UPDATE SET retired_at=excluded.retired_at`,
		k.ID, k.Alg, k.Sealed, k.Public, k.CreatedAt, k.RetiredAt)
	return err
}

const ssoOIDCClientCols = `id,sign_alg,secret_sha256,redirect_uris,note,created_by,created_at`

func scanSSOOIDCClient(sc rowScanner) (port.SSOOIDCClient, error) {
	var c port.SSOOIDCClient
	var uris string
	if err := sc.Scan(&c.ID, &c.SignAlg, &c.SecretSHA256, &uris, &c.Note, &c.CreatedBy, &c.CreatedAt); err != nil {
		return c, err
	}
	return c, jsonstrict.Decode([]byte(uris), &c.RedirectURIs)
}

func (t *txn) ListSSOOIDCClients() ([]port.SSOOIDCClient, error) {
	out, err := queryAll(t.tx, scanSSOOIDCClient, `SELECT `+ssoOIDCClientCols+` FROM sso_oidc_clients ORDER BY id`)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return []port.SSOOIDCClient{}, nil
	}
	return out, nil
}

func (t *txn) SSOOIDCClient(id string) (port.SSOOIDCClient, error) {
	c, ok, err := queryOne(t.tx, scanSSOOIDCClient, `SELECT `+ssoOIDCClientCols+` FROM sso_oidc_clients WHERE id=?`, id)
	if err != nil {
		return c, err
	}
	if !ok {
		return c, fmt.Errorf("sso oidc client %s: %w", id, fault.NotFound)
	}
	return c, nil
}

func (t *txn) AddSSOOIDCClient(c port.SSOOIDCClient) error {
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return err
	}
	if c.RedirectURIs == nil {
		uris = []byte("[]")
	}
	if _, err := t.exec(`INSERT INTO sso_oidc_clients(`+ssoOIDCClientCols+`) VALUES(?,?,?,?,?,?,?)`,
		c.ID, c.SignAlg, c.SecretSHA256, string(uris), c.Note, c.CreatedBy, c.CreatedAt); err != nil {
		if isUniqueConstraint(err) {
			return fmt.Errorf("%w: sso oidc client %s exists", fault.Conflict, c.ID)
		}
		return err
	}
	return nil
}

func (t *txn) DeleteSSOOIDCClient(id string) error {
	n, err := t.exec(`DELETE FROM sso_oidc_clients WHERE id=?`, id)
	if err == nil && n == 0 {
		return fmt.Errorf("sso oidc client %s: %w", id, fault.NotFound)
	}
	if err == nil {
		_, err = t.exec(`DELETE FROM sso_oidc_codes WHERE client=?`, id)
	}
	return err
}

func (t *txn) AddSSOOIDCCode(c port.SSOOIDCCode) error {
	_, err := t.exec(`INSERT INTO sso_oidc_codes(code_sha256,client,username,redirect_uri,challenge,scope,nonce,expires_at)
  VALUES(?,?,?,?,?,?,?,?)`,
		c.CodeSHA256, c.Client, c.Username, c.RedirectURI, c.Challenge, c.Scope, c.Nonce, c.ExpiresAt)
	return err
}

func (t *txn) TakeSSOOIDCCode(codeSHA256 string) (port.SSOOIDCCode, error) {
	c, ok, err := queryOne(t.tx, func(r rowScanner) (port.SSOOIDCCode, error) {
		c := port.SSOOIDCCode{CodeSHA256: codeSHA256}
		err := r.Scan(&c.Client, &c.Username, &c.RedirectURI, &c.Challenge, &c.Scope, &c.Nonce, &c.ExpiresAt)
		return c, err
	}, `SELECT client,username,redirect_uri,challenge,scope,nonce,expires_at FROM sso_oidc_codes WHERE code_sha256=?`, codeSHA256)
	if err != nil {
		return c, err
	}
	if !ok {
		return port.SSOOIDCCode{CodeSHA256: codeSHA256}, fmt.Errorf("sso oidc code: %w", fault.NotFound)
	}
	_, err = t.exec(`DELETE FROM sso_oidc_codes WHERE code_sha256=?`, codeSHA256)
	return c, err
}

func (t *txn) PruneSSOOIDC(now, graceSeconds int64) (int64, error) {
	a, err := t.exec(`DELETE FROM sso_oidc_codes WHERE expires_at<=?`, now)
	if err != nil {
		return 0, err
	}
	b, err := t.exec(`DELETE FROM sso_oidc_keys WHERE retired_at>0 AND retired_at+?<=?`, graceSeconds, now)
	return a + b, err
}
