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

const accountCols = `account,host_user,host_uid,disabled,note,hash,totp_secret,totp_pending,totp_last_step,failures,locked_until,created_at,updated_at`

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
	a, err := scanAccount(t.tx.QueryRow(`SELECT `+accountCols+` FROM identity_accounts WHERE account=?`, user))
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
	rows, err := t.tx.Query(`SELECT ` + accountCols + ` FROM identity_accounts ORDER BY account`)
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
		ON CONFLICT(account) DO UPDATE SET host_user=excluded.host_user, host_uid=excluded.host_uid,
		disabled=excluded.disabled, note=excluded.note, hash=excluded.hash, totp_secret=excluded.totp_secret,
		totp_pending=excluded.totp_pending, totp_last_step=excluded.totp_last_step, failures=excluded.failures,
		locked_until=excluded.locked_until, updated_at=excluded.updated_at`,
		a.User, hu, huid, a.Disabled, a.Note, a.Hash, a.TOTPSecret, a.TOTPPending, a.TOTPLastStep, a.Failures, a.LockedUntil, a.CreatedAt, a.UpdatedAt)
	if err != nil && isUniqueConstraint(err) {
		return fault.New(fault.Conflict, "host account %s is already bound to another account", a.HostUser)
	}
	return err
}

func (t *txn) DeleteAccount(user string) error {
	_, err := t.exec(`DELETE FROM identity_accounts WHERE account=?`, user)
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
	return t.column(`SELECT role FROM access_assignments WHERE account=? ORDER BY role`, user)
}

func (t *txn) RoleHolders(role string) ([]string, error) {
	return t.column(`SELECT account FROM access_assignments WHERE role=? ORDER BY account`, role)
}

func (t *txn) Assignments() (map[string][]string, error) {
	rows, err := t.tx.Query(`SELECT account,role FROM access_assignments ORDER BY account,role`)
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
	n, err := t.exec(`INSERT INTO access_assignments(account,role) VALUES(?,?) ON CONFLICT DO NOTHING`, user, role)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.New(fault.Conflict, "account %s holds the role %s already", user, role)
	}
	return nil
}

func (t *txn) Unassign(user, role string) error {
	n, err := t.exec(`DELETE FROM access_assignments WHERE account=? AND role=?`, user, role)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.New(fault.NotFound, "account %s does not hold the role %s", user, role)
	}
	return nil
}

const sessionCols = `token_sha256,id,account,via,created_at,last_seen_at,expires_at`

func scanSession(row interface{ Scan(...any) error }) (port.Session, error) {
	var s port.Session
	err := row.Scan(&s.TokenSHA256, &s.ID, &s.User, &s.Via, &s.CreatedAt, &s.LastSeenAt, &s.ExpiresAt)
	return s, err
}

func (t *txn) ListSessions(user string) ([]port.Session, error) {
	rows, err := t.tx.Query(`SELECT `+sessionCols+` FROM identity_sessions WHERE account=? ORDER BY created_at DESC, id `, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []port.Session{}
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (t *txn) AddSession(s port.Session) error {
	_, err := t.exec(`INSERT INTO identity_sessions(`+sessionCols+`) VALUES(?,?,?,?,?,?,?)`,
		s.TokenSHA256, s.ID, s.User, s.Via, s.CreatedAt, s.LastSeenAt, s.ExpiresAt)
	return err
}

func (t *txn) session(where string, arg string) (port.Session, error) {
	s, err := scanSession(t.tx.QueryRow(`SELECT `+sessionCols+` FROM identity_sessions WHERE `+where+`=?`, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return s, fmt.Errorf("session: %w", fault.NotFound)
	}
	return s, err
}

func (t *txn) Session(tokenSHA256 string) (port.Session, error) {
	return t.session("token_sha256", tokenSHA256)
}

func (t *txn) SessionByID(id string) (port.Session, error) { return t.session("id", id) }

func (t *txn) DeleteSession(tokenSHA256 string) error {
	_, err := t.exec(`DELETE FROM identity_sessions WHERE token_sha256=?`, tokenSHA256)
	return err
}

func (t *txn) RevokeSession(id string) error {
	n, err := t.exec(`DELETE FROM identity_sessions WHERE id=?`, id)
	if err == nil && n == 0 {
		err = fault.New(fault.NotFound, "no session %s", id)
	}
	return err
}

func (t *txn) TouchSession(tokenSHA256 string, at int64) error {
	_, err := t.exec(`UPDATE identity_sessions SET last_seen_at=? WHERE token_sha256=?`, at, tokenSHA256)
	return err
}

func (t *txn) DeleteSessionsOf(user string) (int64, error) {
	return t.exec(`DELETE FROM identity_sessions WHERE account=?`, user)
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
		if isUniqueConstraint(err) {
			return fmt.Errorf("%w: oidc client %s exists", fault.Conflict, c.ID)
		}
		return err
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

// builtinRoles presets the built-in roles of a fresh database: admin
// (locked, no version) and member at version 1, its managed template.
func builtinRoles(t *txn) error {
	if _, err := t.exec(`INSERT INTO access_roles(name,builtin,note,current_version,created_by,created_at) VALUES(?,1,'everything',NULL,'airctl',0)`, policy.RoleAdmin); err != nil {
		return err
	}
	if _, err := t.exec(`INSERT INTO access_roles(name,builtin,note,current_version,created_by,created_at) VALUES(?,1,'the default role: everyday reads',1,'airctl',0)`, policy.RoleMember); err != nil {
		return err
	}
	rules := policy.MemberTemplate()
	d := policy.Digest(rules)
	if err := t.PutTemplateNotice(policy.TemplateNotice{Digest: d, Version: 1, State: policy.TemplateAdopted, DecidedBy: "airctl"}); err != nil {
		return err
	}
	return t.insertVersion(policy.Version{Role: policy.RoleMember, Version: 1, Rules: rules, Digest: d, Source: policy.SourceManaged, TemplateDigest: d, CreatedBy: "airctl"})
}

const roleCols = `name,builtin,note,coalesce(current_version,0),created_by,created_at`

func scanRole(row interface{ Scan(...any) error }) (policy.Role, error) {
	var r policy.Role
	err := row.Scan(&r.Name, &r.Builtin, &r.Note, &r.Current, &r.CreatedBy, &r.CreatedAt)
	return r, err
}

func (t *txn) ListRoles() ([]policy.Role, error) {
	rows, err := t.tx.Query(`SELECT ` + roleCols + ` FROM access_roles ORDER BY builtin DESC, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []policy.Role{}
	for rows.Next() {
		r, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) Role(name string) (policy.Role, error) {
	r, err := scanRole(t.tx.QueryRow(`SELECT `+roleCols+` FROM access_roles WHERE name=?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return r, fault.New(fault.NotFound, "role %s does not exist", name)
	}
	return r, err
}

func (t *txn) CreateRole(r policy.Role, v policy.Version) error {
	n, err := t.exec(`INSERT INTO access_roles(name,builtin,note,current_version,created_by,created_at) VALUES(?,0,?,?,?,?) ON CONFLICT DO NOTHING`,
		r.Name, r.Note, v.Version, r.CreatedBy, r.CreatedAt)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.New(fault.Conflict, "role %s exists", r.Name)
	}
	return t.insertVersion(v)
}

func (t *txn) DeleteRole(name string) error {
	n, err := t.exec(`DELETE FROM access_roles WHERE name=? AND builtin=0`, name)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.New(fault.NotFound, "role %s does not exist", name)
	}
	return nil
}

func (t *txn) AddVersion(v policy.Version) error {
	if err := t.insertVersion(v); err != nil {
		return err
	}
	n, err := t.exec(`UPDATE access_roles SET current_version=? WHERE name=? AND current_version IS NOT NULL`, v.Version, v.Role)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.New(fault.NotFound, "role %s has no versions", v.Role)
	}
	return nil
}

func (t *txn) insertVersion(v policy.Version) error {
	rules, err := json.Marshal(v.Rules)
	if err != nil {
		return err
	}
	_, err = t.exec(`INSERT INTO access_role_versions(role,version,rules,digest,source,template_digest,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		v.Role, v.Version, string(rules), v.Digest, v.Source, v.TemplateDigest, v.CreatedBy, v.CreatedAt)
	return err
}

const versionCols = `role,version,rules,digest,source,template_digest,created_by,created_at`

func (t *txn) versions(where string, args ...any) ([]policy.Version, error) {
	rows, err := t.tx.Query(`SELECT `+versionCols+` FROM access_role_versions `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []policy.Version{}
	for rows.Next() {
		var v policy.Version
		var rules string
		if err := rows.Scan(&v.Role, &v.Version, &rules, &v.Digest, &v.Source, &v.TemplateDigest, &v.CreatedBy, &v.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(rules), &v.Rules); err != nil {
			return nil, fmt.Errorf("role %s version %d: %w", v.Role, v.Version, err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (t *txn) Version(role string, n int64) (policy.Version, error) {
	vs, err := t.versions(`WHERE role=? AND version=?`, role, n)
	if err != nil {
		return policy.Version{}, err
	}
	if len(vs) == 0 {
		return policy.Version{}, fault.New(fault.NotFound, "role %s has no version %d", role, n)
	}
	return vs[0], nil
}

func (t *txn) Versions(role string) ([]policy.Version, error) {
	return t.versions(`WHERE role=? ORDER BY version`, role)
}

func (t *txn) AuthzRevision() (int64, error) {
	var n int64
	err := t.tx.QueryRow(`SELECT CAST(value AS INTEGER) FROM meta WHERE key='authz_revision'`).Scan(&n)
	return n, err
}

func (t *txn) TemplateNotice() (policy.TemplateNotice, error) {
	var n policy.TemplateNotice
	var added, dropped string
	err := t.tx.QueryRow(`SELECT digest,version,added,dropped,state,decided_by,decided_at FROM access_template WHERE role='member'`).
		Scan(&n.Digest, &n.Version, &added, &dropped, &n.State, &n.DecidedBy, &n.DecidedAt)
	if err != nil {
		return n, err
	}
	if err := json.Unmarshal([]byte(added), &n.Added); err != nil {
		return n, err
	}
	return n, json.Unmarshal([]byte(dropped), &n.Dropped)
}

func (t *txn) PutTemplateNotice(n policy.TemplateNotice) error {
	added, _ := json.Marshal(append([]string{}, n.Added...))
	dropped, _ := json.Marshal(append([]string{}, n.Dropped...))
	_, err := t.exec(`INSERT INTO access_template(role,digest,version,added,dropped,state,decided_by,decided_at) VALUES('member',?,?,?,?,?,?,?)
  ON CONFLICT(role) DO UPDATE SET digest=excluded.digest, version=excluded.version, added=excluded.added, dropped=excluded.dropped,
  state=excluded.state, decided_by=excluded.decided_by, decided_at=excluded.decided_at `, n.Digest, n.Version, string(added), string(dropped), n.State, n.DecidedBy, n.DecidedAt)
	return err
}

func (t *txn) Current(roles []string) ([]policy.Version, error) {
	if len(roles) == 0 {
		return []policy.Version{}, nil
	}
	placeholders := strings.Repeat("?,", len(roles))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]any, len(roles))
	for i, r := range roles {
		args[i] = r
	}
	vs, err := t.versions(`WHERE (role, version) IN (SELECT name, current_version FROM access_roles WHERE name IN (`+placeholders+`))`, args...)
	if err != nil {
		return nil, err
	}
	byRole := make(map[string]policy.Version, len(vs))
	for _, v := range vs {
		byRole[v.Role] = v
	}
	out := make([]policy.Version, 0, len(vs))
	for _, r := range roles {
		if v, ok := byRole[r]; ok {
			out = append(out, v)
		}
	}
	return out, nil
}
