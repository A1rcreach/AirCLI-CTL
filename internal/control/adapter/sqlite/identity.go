package sqlite

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// ---- identity ----

const accountCols = `user,host_user,host_uid,disabled,note,hash,totp_secret,totp_pending,totp_last_step,failures,locked_until,created_at,updated_at`

func scanAccount(sc interface{ Scan(...any) error }) (port.Account, error) {
	var a port.Account
	var hu sql.NullString
	var huid sql.NullInt64
	err := sc.Scan(&a.User, &hu, &huid, &a.Disabled, &a.Note, &a.Hash, &a.TOTPSecret, &a.TOTPPending, &a.TOTPLastStep,
		&a.Failures, &a.LockedUntil, &a.CreatedAt, &a.UpdatedAt)
	a.HostUser, a.HostUID = hu.String, uint32(huid.Int64)
	return a, err
}

func (t *txn) Account(user string) (port.Account, error) {
	a, err := scanAccount(t.tx.QueryRow(`SELECT `+accountCols+` FROM identity_accounts WHERE user=?`, user))
	if errors.Is(err, sql.ErrNoRows) {
		return a, fmt.Errorf("account %s: %w", user, fault.NotFound)
	}
	return a, err
}

func (t *txn) AccountByHostUID(uid uint32) (port.Account, error) {
	a, err := scanAccount(t.tx.QueryRow(`SELECT `+accountCols+` FROM identity_accounts WHERE host_uid=?`, uid))
	if errors.Is(err, sql.ErrNoRows) {
		return a, fmt.Errorf("account of uid %d: %w", uid, fault.NotFound)
	}
	return a, err
}

func (t *txn) ListAccounts() ([]port.Account, error) {
	rows, err := t.tx.Query(`SELECT ` + accountCols + ` FROM identity_accounts ORDER BY user`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []port.Account{}
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (t *txn) PutAccount(a port.Account) error {
	var hu, huid any
	if a.HostUser != "" {
		hu, huid = a.HostUser, int64(a.HostUID)
	}
	_, err := t.exec(`INSERT INTO identity_accounts(`+accountCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(user) DO UPDATE SET host_user=excluded.host_user, host_uid=excluded.host_uid,
		disabled=excluded.disabled, note=excluded.note, hash=excluded.hash, totp_secret=excluded.totp_secret,
		totp_pending=excluded.totp_pending, totp_last_step=excluded.totp_last_step, failures=excluded.failures,
		locked_until=excluded.locked_until, updated_at=excluded.updated_at`,
		a.User, hu, huid, a.Disabled, a.Note, a.Hash, a.TOTPSecret, a.TOTPPending, a.TOTPLastStep, a.Failures, a.LockedUntil, a.CreatedAt, a.UpdatedAt)
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return fault.New(fault.Conflict, "host account %s is already bound to another account", a.HostUser)
	}
	return err
}

func (t *txn) DeleteAccount(user string) error {
	_, err := t.exec(`DELETE FROM identity_accounts WHERE user=?`, user)
	return err
}

// column runs a query of one text column.
func (t *txn) column(q string, a ...any) ([]string, error) {
	rows, err := t.tx.Query(q, a...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (t *txn) RolesOf(user string) ([]string, error) {
	return t.column(`SELECT role FROM policy_assignments WHERE account=? ORDER BY role`, user)
}

func (t *txn) RoleHolders(role string) ([]string, error) {
	return t.column(`SELECT account FROM policy_assignments WHERE role=? ORDER BY account`, role)
}

func (t *txn) Assignments() (map[string][]string, error) {
	rows, err := t.tx.Query(`SELECT account,role FROM policy_assignments ORDER BY account,role`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var a, r string
		if err := rows.Scan(&a, &r); err != nil {
			return nil, err
		}
		out[a] = append(out[a], r)
	}
	return out, rows.Err()
}

func (t *txn) Assign(user, role string) error {
	n, err := t.exec(`INSERT INTO policy_assignments(account,role) VALUES(?,?) ON CONFLICT DO NOTHING`, user, role)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.New(fault.Conflict, "account %s holds the role %s already", user, role)
	}
	return nil
}

func (t *txn) Unassign(user, role string) error {
	n, err := t.exec(`DELETE FROM policy_assignments WHERE account=? AND role=?`, user, role)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.New(fault.NotFound, "account %s does not hold the role %s", user, role)
	}
	return nil
}

func (t *txn) ListSessions() ([]port.Session, error) {
	rows, err := t.tx.Query(`SELECT token_sha256,user,created_at,expires_at FROM identity_sessions ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []port.Session{}
	for rows.Next() {
		var s port.Session
		if err := rows.Scan(&s.TokenSHA256, &s.User, &s.CreatedAt, &s.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (t *txn) AddSession(s port.Session) error {
	_, err := t.exec(`INSERT INTO identity_sessions(token_sha256,user,created_at,expires_at) VALUES(?,?,?,?)`,
		s.TokenSHA256, s.User, s.CreatedAt, s.ExpiresAt)
	return err
}

func (t *txn) Session(tokenSHA256 string) (port.Session, error) {
	s := port.Session{TokenSHA256: tokenSHA256}
	err := t.tx.QueryRow(`SELECT user,created_at,expires_at FROM identity_sessions WHERE token_sha256=?`, tokenSHA256).
		Scan(&s.User, &s.CreatedAt, &s.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return s, fmt.Errorf("session: %w", fault.NotFound)
	}
	return s, err
}

func (t *txn) DeleteSession(tokenSHA256 string) error {
	_, err := t.exec(`DELETE FROM identity_sessions WHERE token_sha256=?`, tokenSHA256)
	return err
}

func (t *txn) DeleteSessionsOf(user string) (int64, error) {
	return t.exec(`DELETE FROM identity_sessions WHERE user=?`, user)
}

func (t *txn) PruneSessions(now int64) (int64, error) {
	return t.exec(`DELETE FROM identity_sessions WHERE expires_at<=?`, now)
}

// ---- identity: OIDC provider ----

func (t *txn) ListOIDCKeys() ([]port.OIDCKey, error) {
	rows, err := t.tx.Query(`SELECT id,alg,sealed,public,created_at,retired_at FROM identity_oidc_keys ORDER BY created_at,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.OIDCKey
	for rows.Next() {
		var k port.OIDCKey
		if err := rows.Scan(&k.ID, &k.Alg, &k.Sealed, &k.Public, &k.CreatedAt, &k.RetiredAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (t *txn) PutOIDCKey(k port.OIDCKey) error {
	_, err := t.exec(`INSERT INTO identity_oidc_keys(id,alg,sealed,public,created_at,retired_at) VALUES(?,?,?,?,?,?)
  ON CONFLICT(id) DO UPDATE SET retired_at=excluded.retired_at`,
		k.ID, k.Alg, k.Sealed, k.Public, k.CreatedAt, k.RetiredAt)
	return err
}

const oidcClientCols = `id,sign_alg,secret_sha256,redirect_uris,account,note,created_by,created_at`

func scanOIDCClient(sc interface{ Scan(...any) error }) (port.OIDCClient, error) {
	var c port.OIDCClient
	var uris string
	if err := sc.Scan(&c.ID, &c.SignAlg, &c.SecretSHA256, &uris, &c.Account, &c.Note, &c.CreatedBy, &c.CreatedAt); err != nil {
		return c, err
	}
	return c, json.Unmarshal([]byte(uris), &c.RedirectURIs)
}

func (t *txn) ListOIDCClients() ([]port.OIDCClient, error) {
	rows, err := t.tx.Query(`SELECT ` + oidcClientCols + ` FROM identity_oidc_clients ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.OIDCClient
	for rows.Next() {
		c, err := scanOIDCClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (t *txn) OIDCClient(id string) (port.OIDCClient, error) {
	c, err := scanOIDCClient(t.tx.QueryRow(`SELECT `+oidcClientCols+` FROM identity_oidc_clients WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, fmt.Errorf("oidc client %s: %w", id, fault.NotFound)
	}
	return c, err
}

func (t *txn) AddOIDCClient(c port.OIDCClient) error {
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return err
	}
	if c.RedirectURIs == nil {
		uris = []byte("[]")
	}
	if _, err := t.exec(`INSERT INTO identity_oidc_clients(`+oidcClientCols+`) VALUES(?,?,?,?,?,?,?,?)`,
		c.ID, c.SignAlg, c.SecretSHA256, string(uris), c.Account, c.Note, c.CreatedBy, c.CreatedAt); err != nil {
		return fmt.Errorf("%w: oidc client %s exists", fault.Conflict, c.ID)
	}
	return nil
}

func (t *txn) DeleteOIDCClient(id string) error {
	n, err := t.exec(`DELETE FROM identity_oidc_clients WHERE id=?`, id)
	if err == nil && n == 0 {
		return fmt.Errorf("oidc client %s: %w", id, fault.NotFound)
	}
	if err == nil {
		_, err = t.exec(`DELETE FROM identity_oidc_codes WHERE client=?`, id)
	}
	return err
}

func (t *txn) AddOIDCCode(c port.OIDCCode) error {
	_, err := t.exec(`INSERT INTO identity_oidc_codes(code_sha256,client,account,redirect_uri,challenge,scope,nonce,expires_at)
  VALUES(?,?,?,?,?,?,?,?)`,
		c.CodeSHA256, c.Client, c.Account, c.RedirectURI, c.Challenge, c.Scope, c.Nonce, c.ExpiresAt)
	return err
}

func (t *txn) TakeOIDCCode(codeSHA256 string) (port.OIDCCode, error) {
	c := port.OIDCCode{CodeSHA256: codeSHA256}
	err := t.tx.QueryRow(`SELECT client,account,redirect_uri,challenge,scope,nonce,expires_at FROM identity_oidc_codes WHERE code_sha256=?`, codeSHA256).
		Scan(&c.Client, &c.Account, &c.RedirectURI, &c.Challenge, &c.Scope, &c.Nonce, &c.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return c, fmt.Errorf("oidc code: %w", fault.NotFound)
	}
	if err != nil {
		return c, err
	}
	_, err = t.exec(`DELETE FROM identity_oidc_codes WHERE code_sha256=?`, codeSHA256)
	return c, err
}

func (t *txn) PruneOIDC(now, graceSeconds int64) (int64, error) {
	a, err := t.exec(`DELETE FROM identity_oidc_codes WHERE expires_at<=?`, now)
	if err != nil {
		return 0, err
	}
	b, err := t.exec(`DELETE FROM identity_oidc_keys WHERE retired_at>0 AND retired_at+?<=?`, graceSeconds, now)
	return a + b, err
}

// ---- policy ----

func (t *txn) ListRoles() ([]policy.Role, error) {
	rows, err := t.tx.Query(`SELECT name,note,created_by,created_at FROM policy_roles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []policy.Role{}
	for rows.Next() {
		var r policy.Role
		if err := rows.Scan(&r.Name, &r.Note, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) Role(name string) (policy.Role, error) {
	r := policy.Role{Name: name}
	err := t.tx.QueryRow(`SELECT note,created_by,created_at FROM policy_roles WHERE name=?`, name).Scan(&r.Note, &r.CreatedBy, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r, fmt.Errorf("role %s: %w", name, fault.NotFound)
	}
	return r, err
}

func (t *txn) PutRole(r policy.Role) error {
	_, err := t.exec(`INSERT INTO policy_roles(name,note,created_by,created_at) VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET note=excluded.note`,
		r.Name, r.Note, r.CreatedBy, r.CreatedAt)
	return err
}

func (t *txn) DeleteRole(name string) error {
	if _, err := t.exec(`DELETE FROM policy_permissions WHERE role=?`, name); err != nil {
		return err
	}
	n, err := t.exec(`DELETE FROM policy_roles WHERE name=?`, name)
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("role %s: %w", name, fault.NotFound)
	}
	return nil
}

func (t *txn) ListPermissions() ([]policy.Permission, error) {
	rows, err := t.tx.Query(`SELECT id,role,ops,selector,note,created_by,created_at FROM policy_permissions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []policy.Permission{}
	for rows.Next() {
		var g policy.Permission
		var ops, sel string
		if err := rows.Scan(&g.ID, &g.Role, &ops, &sel, &g.Note, &g.CreatedBy, &g.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(ops), &g.Ops); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(sel), &g.Selector); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (t *txn) AddPermission(g policy.Permission) (int64, error) {
	ops, _ := json.Marshal(g.Ops)
	sel, _ := json.Marshal(g.Selector)
	res, err := t.tx.Exec(`INSERT INTO policy_permissions(role,ops,selector,note,created_by,created_at) VALUES(?,?,?,?,?,?)`,
		g.Role, string(ops), string(sel), g.Note, g.CreatedBy, g.CreatedAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (t *txn) DeletePermission(id int64) error {
	n, err := t.exec(`DELETE FROM policy_permissions WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("permission %d: %w", id, fault.NotFound)
	}
	return nil
}

// ---- settings ----

func (t *txn) ListSettings() ([]port.Setting, error) {
	rows, err := t.tx.Query(`SELECT key,value,updated_by,updated_at FROM settings ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.Setting
	for rows.Next() {
		var s port.Setting
		if err := rows.Scan(&s.Key, &s.Value, &s.UpdatedBy, &s.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (t *txn) PutSetting(s port.Setting) error {
	_, err := t.exec(`INSERT INTO settings(key,value,updated_by,updated_at) VALUES(?,?,?,?)
  ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_by=excluded.updated_by, updated_at=excluded.updated_at`,
		s.Key, s.Value, s.UpdatedBy, s.UpdatedAt)
	return err
}
