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
		return fault.User(fault.Conflict, "err.detail.identity.host_account_already_bound_another_account", map[string]string{"account": fmt.Sprint(a.HostUser)}, "host account %s is already bound to another account", a.HostUser)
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
	return t.column(`SELECT role FROM access_grants WHERE account=? AND source='role' ORDER BY role`, user)
}

func (t *txn) RoleHolders(role string) ([]string, error) {
	return t.column(`SELECT account FROM access_grants WHERE role=? AND source='role' ORDER BY account`, role)
}

func (t *txn) Assignments() (map[string][]string, error) {
	rows, err := t.tx.Query(`SELECT account,role FROM access_grants WHERE source='role' ORDER BY account,role`)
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
	n, err := t.exec(`INSERT INTO access_grants(id,account,source,role,rules,not_before,not_after,created_by,created_at) VALUES(?,?,'role',?,'[]',0,0,'airctl',0) ON CONFLICT DO NOTHING`,
		"role:"+user+":"+role, user, role)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.User(fault.Conflict, "err.detail.identity.account_already_holds_the_role", map[string]string{"account": fmt.Sprint(user), "role": fmt.Sprint(role)}, "account %s already holds the role %s", user, role)
	}
	return nil
}

func (t *txn) Unassign(user, role string) error {
	n, err := t.exec(`DELETE FROM access_grants WHERE account=? AND role=? AND source='role'`, user, role)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.User(fault.NotFound, "err.detail.identity.account_does_not_hold_the_role", map[string]string{"account": fmt.Sprint(user), "role": fmt.Sprint(role)}, "account %s does not hold the role %s", user, role)
	}
	return nil
}

const grantCols = `id,account,source,coalesce(role,''),rules,not_before,not_after,created_by,created_at`

func scanGrant(sc interface{ Scan(...any) error }) (policy.Grant, error) {
	var g policy.Grant
	var rules string
	err := sc.Scan(&g.ID, &g.Account, &g.Source, &g.Role, &rules, &g.NotBefore, &g.NotAfter, &g.CreatedBy, &g.CreatedAt)
	if err != nil {
		return g, err
	}
	if err := json.Unmarshal([]byte(rules), &g.Rules); err != nil {
		return g, err
	}
	return g, nil
}

func (t *txn) grants(where string, args ...any) ([]policy.Grant, error) {
	rows, err := t.tx.Query(`SELECT `+grantCols+` FROM access_grants `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []policy.Grant{}
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (t *txn) GrantsOf(account string) ([]policy.Grant, error) {
	return t.grants(`WHERE account=? ORDER BY created_at, id`, account)
}

func (t *txn) ListGrants(account string) ([]policy.Grant, error) {
	if account == "" {
		return t.grants(`ORDER BY account, created_at, id`)
	}
	return t.GrantsOf(account)
}

func (t *txn) AccessGrant(id string) (policy.Grant, error) {
	gs, err := t.grants(`WHERE id=?`, id)
	if err != nil {
		return policy.Grant{}, err
	}
	if len(gs) == 0 {
		return policy.Grant{}, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "grant", "name": fmt.Sprint(id)}, "grant %s does not exist", id)
	}
	return gs[0], nil
}

func (t *txn) PutAccessGrant(g policy.Grant) error {
	rules, err := json.Marshal(append([]policy.Rule{}, g.Rules...))
	if err != nil {
		return err
	}
	var role any
	if g.Role != "" {
		role = g.Role
	}
	_, err = t.exec(`INSERT INTO access_grants(id,account,source,role,rules,not_before,not_after,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		g.ID, g.Account, g.Source, role, string(rules), g.NotBefore, g.NotAfter, g.CreatedBy, g.CreatedAt)
	if err != nil && isUniqueConstraint(err) {
		return fault.User(fault.Conflict, "err.detail.access.grant_exists", map[string]string{"grant": fmt.Sprint(g.ID)}, "grant %s exists", g.ID)
	}
	return err
}

func (t *txn) DeleteAccessGrant(id string) error {
	n, err := t.exec(`DELETE FROM access_grants WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "grant", "name": fmt.Sprint(id)}, "grant %s does not exist", id)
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
		err = fault.User(fault.NotFound, "err.detail.identity.no_session", map[string]string{"session": fmt.Sprint(id)}, "no session %s", id)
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

// ---- identity: Scoped API tokens ----

const apiTokenCols = `id,token_sha256,account,name,ops,nodes,services,expires_at,last_used_at,revoked_at,created_at`

func scanAPIToken(sc interface{ Scan(...any) error }) (port.APIToken, error) {
	var t port.APIToken
	var opsJSON, nodesJSON, svcsJSON string
	if err := sc.Scan(&t.ID, &t.TokenSHA256, &t.Account, &t.Name, &opsJSON, &nodesJSON, &svcsJSON,
		&t.ExpiresAt, &t.LastUsedAt, &t.RevokedAt, &t.CreatedAt); err != nil {
		return t, err
	}
	if err := json.Unmarshal([]byte(opsJSON), &t.Ops); err != nil {
		return t, err
	}
	if err := json.Unmarshal([]byte(nodesJSON), &t.Nodes); err != nil {
		return t, err
	}
	if err := json.Unmarshal([]byte(svcsJSON), &t.Services); err != nil {
		return t, err
	}
	return t, nil
}

func (t *txn) AddAPIToken(tok port.APIToken) error {
	ops, _ := json.Marshal(append([]string{}, tok.Ops...))
	nodes, _ := json.Marshal(append([]string{}, tok.Nodes...))
	svcs, _ := json.Marshal(append([]string{}, tok.Services...))
	_, err := t.exec(`INSERT INTO identity_api_tokens(`+apiTokenCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		tok.ID, tok.TokenSHA256, tok.Account, tok.Name, string(ops), string(nodes), string(svcs),
		tok.ExpiresAt, tok.LastUsedAt, tok.RevokedAt, tok.CreatedAt)
	return err
}

func (t *txn) ListAPITokens(account string) ([]port.APIToken, error) {
	rows, err := t.tx.Query(`SELECT `+apiTokenCols+` FROM identity_api_tokens WHERE (?='' OR account=?) ORDER BY created_at DESC`, account, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []port.APIToken{}
	for rows.Next() {
		tok, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, tok)
	}
	return out, rows.Err()
}

func (t *txn) APITokenByHash(tokenSHA256 string) (port.APIToken, error) {
	tok, err := scanAPIToken(t.tx.QueryRow(`SELECT `+apiTokenCols+` FROM identity_api_tokens WHERE token_sha256=?`, tokenSHA256))
	if errors.Is(err, sql.ErrNoRows) {
		return tok, fmt.Errorf("api token: %w", fault.NotFound)
	}
	return tok, err
}

func (t *txn) TouchAPIToken(id string, at int64) error {
	_, err := t.exec(`UPDATE identity_api_tokens SET last_used_at=? WHERE id=?`, at, id)
	return err
}

func (t *txn) RevokeAPIToken(id string, at int64) error {
	n, err := t.exec(`UPDATE identity_api_tokens SET revoked_at=? WHERE id=? AND revoked_at=0`, at, id)
	if err == nil && n == 0 {
		var exists int
		if qerr := t.tx.QueryRow(`SELECT count(*) FROM identity_api_tokens WHERE id=?`, id).Scan(&exists); qerr == nil && exists == 0 {
			return fmt.Errorf("api token %s: %w", id, fault.NotFound)
		}
	}
	return err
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
		return r, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "role", "name": fmt.Sprint(name)}, "role %s does not exist", name)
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
		return fault.User(fault.Conflict, "err.detail.node.exists", map[string]string{"kind": "role", "name": fmt.Sprint(r.Name)}, "role %s exists", r.Name)
	}
	return t.insertVersion(v)
}

func (t *txn) DeleteRole(name string) error {
	n, err := t.exec(`DELETE FROM access_roles WHERE name=? AND builtin=0`, name)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "role", "name": fmt.Sprint(name)}, "role %s does not exist", name)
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
		return fault.User(fault.NotFound, "err.detail.access.role_has_no_versions", map[string]string{"role": fmt.Sprint(v.Role)}, "role %s has no versions", v.Role)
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
		return policy.Version{}, fault.User(fault.NotFound, "err.detail.access.role_has_no_version", map[string]string{"role": fmt.Sprint(role), "version": fmt.Sprint(n)}, "role %s has no version %d", role, n)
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
