package sqlite

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

// ---- policy: roles, versions, grants, template notice, authz revision ----

// builtinRoles presets the built-in roles of a fresh database: admin
// (locked, no version) and member at version 1, its managed template.
func builtinRoles(t *txn, seed Seed) error {
	if _, err := t.exec(`INSERT INTO access_roles(name,builtin,note,current_version,created_by,created_at) VALUES(?,1,'everything',NULL,'airctl',0)`, port.RoleAdmin); err != nil {
		return err
	}
	if _, err := t.exec(`INSERT INTO access_roles(name,builtin,note,current_version,created_by,created_at) VALUES(?,1,'the default role: everyday reads',1,'airctl',0)`, port.RoleMember); err != nil {
		return err
	}
	rules := seed.MemberRules
	if rules == nil {
		rules = []dpol.Rule{}
	}
	d := seed.MemberDigest
	if err := t.PutTemplateNotice(port.TemplateNotice{Digest: d, Version: 1, State: port.TemplateAdopted, DecidedBy: "airctl"}); err != nil {
		return err
	}
	return t.insertVersion(port.RoleVersion{Role: port.RoleMember, Version: 1, Rules: rules, Digest: d, Source: port.SourceManaged, TemplateDigest: d, CreatedBy: "airctl"})
}

const roleCols = `name,builtin,note,coalesce(current_version,0),created_by,created_at`

func scanRole(row interface{ Scan(...any) error }) (port.Role, error) {
	var r port.Role
	err := row.Scan(&r.Name, &r.Builtin, &r.Note, &r.Current, &r.CreatedBy, &r.CreatedAt)
	return r, err
}

func (t *txn) ListRoles() ([]port.Role, error) {
	rows, err := t.tx.Query(`SELECT ` + roleCols + ` FROM access_roles ORDER BY builtin DESC, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []port.Role{}
	for rows.Next() {
		r, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) Role(name string) (port.Role, error) {
	r, err := scanRole(t.tx.QueryRow(`SELECT `+roleCols+` FROM access_roles WHERE name=?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return r, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "role", "name": fmt.Sprint(name)}, "role %s does not exist", name)
	}
	return r, err
}

func (t *txn) CreateRole(r port.Role, v port.RoleVersion) error {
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

func (t *txn) AddVersion(v port.RoleVersion) error {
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

func (t *txn) insertVersion(v port.RoleVersion) error {
	rules, err := json.Marshal(v.Rules)
	if err != nil {
		return err
	}
	_, err = t.exec(`INSERT INTO access_role_versions(role,version,rules,digest,source,template_digest,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		v.Role, v.Version, string(rules), v.Digest, v.Source, v.TemplateDigest, v.CreatedBy, v.CreatedAt)
	return err
}

const versionCols = `role,version,rules,digest,source,template_digest,created_by,created_at`

func (t *txn) versions(where string, args ...any) ([]port.RoleVersion, error) {
	rows, err := t.tx.Query(`SELECT `+versionCols+` FROM access_role_versions `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []port.RoleVersion{}
	for rows.Next() {
		var v port.RoleVersion
		var rules string
		if err := rows.Scan(&v.Role, &v.Version, &rules, &v.Digest, &v.Source, &v.TemplateDigest, &v.CreatedBy, &v.CreatedAt); err != nil {
			return nil, err
		}
		if err := jsonstrict.Decode([]byte(rules), &v.Rules); err != nil {
			return nil, fmt.Errorf("role %s version %d: %w", v.Role, v.Version, err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (t *txn) Version(role string, n int64) (port.RoleVersion, error) {
	vs, err := t.versions(`WHERE role=? AND version=?`, role, n)
	if err != nil {
		return port.RoleVersion{}, err
	}
	if len(vs) == 0 {
		return port.RoleVersion{}, fault.User(fault.NotFound, "err.detail.access.role_has_no_version", map[string]string{"role": fmt.Sprint(role), "version": fmt.Sprint(n)}, "role %s has no version %d", role, n)
	}
	return vs[0], nil
}

func (t *txn) Versions(role string) ([]port.RoleVersion, error) {
	return t.versions(`WHERE role=? ORDER BY version`, role)
}

func (t *txn) Current(roles []string) ([]port.RoleVersion, error) {
	if len(roles) == 0 {
		return []port.RoleVersion{}, nil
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
	byRole := make(map[string]port.RoleVersion, len(vs))
	for _, v := range vs {
		byRole[v.Role] = v
	}
	out := make([]port.RoleVersion, 0, len(vs))
	for _, r := range roles {
		if v, ok := byRole[r]; ok {
			out = append(out, v)
		}
	}
	return out, nil
}

func (t *txn) AuthzRevision() (int64, error) {
	var n int64
	err := t.tx.QueryRow(`SELECT CAST(value AS INTEGER) FROM meta WHERE key='authz_revision'`).Scan(&n)
	return n, err
}

func (t *txn) TemplateNotice() (port.TemplateNotice, error) {
	var n port.TemplateNotice
	var added, dropped string
	err := t.tx.QueryRow(`SELECT digest,version,added,dropped,state,decided_by,decided_at FROM access_template WHERE role='member'`).
		Scan(&n.Digest, &n.Version, &added, &dropped, &n.State, &n.DecidedBy, &n.DecidedAt)
	if err != nil {
		return n, err
	}
	if err := jsonstrict.Decode([]byte(added), &n.Added); err != nil {
		return n, err
	}
	return n, jsonstrict.Decode([]byte(dropped), &n.Dropped)
}

func (t *txn) PutTemplateNotice(n port.TemplateNotice) error {
	added, _ := json.Marshal(append([]string{}, n.Added...))
	dropped, _ := json.Marshal(append([]string{}, n.Dropped...))
	_, err := t.exec(`INSERT INTO access_template(role,digest,version,added,dropped,state,decided_by,decided_at) VALUES('member',?,?,?,?,?,?,?)
  ON CONFLICT(role) DO UPDATE SET digest=excluded.digest, version=excluded.version, added=excluded.added, dropped=excluded.dropped,
  state=excluded.state, decided_by=excluded.decided_by, decided_at=excluded.decided_at `, n.Digest, n.Version, string(added), string(dropped), n.State, n.DecidedBy, n.DecidedAt)
	return err
}

// ---- access grants (owned exclusively by policy) ----

const grantCols = `id,account,source,coalesce(role,''),rules,not_before,not_after,created_by,created_at`

func scanGrant(sc interface{ Scan(...any) error }) (port.AccessGrant, error) {
	var g port.AccessGrant
	var rules string
	err := sc.Scan(&g.ID, &g.Account, &g.Source, &g.Role, &rules, &g.NotBefore, &g.NotAfter, &g.CreatedBy, &g.CreatedAt)
	if err != nil {
		return g, err
	}
	if err := jsonstrict.Decode([]byte(rules), &g.Rules); err != nil {
		return g, err
	}
	return g, nil
}

func (t *txn) grants(where string, args ...any) ([]port.AccessGrant, error) {
	rows, err := t.tx.Query(`SELECT `+grantCols+` FROM access_grants `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []port.AccessGrant{}
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (t *txn) GrantsOf(account string) ([]port.AccessGrant, error) {
	return t.grants(`WHERE account=? ORDER BY created_at, id`, account)
}

func (t *txn) ListGrants(account string) ([]port.AccessGrant, error) {
	if account == "" {
		return t.grants(`ORDER BY account, created_at, id`)
	}
	return t.GrantsOf(account)
}

func (t *txn) AccessGrant(id string) (port.AccessGrant, error) {
	gs, err := t.grants(`WHERE id=?`, id)
	if err != nil {
		return port.AccessGrant{}, err
	}
	if len(gs) == 0 {
		return port.AccessGrant{}, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "grant", "name": fmt.Sprint(id)}, "grant %s does not exist", id)
	}
	return gs[0], nil
}

func (t *txn) PutAccessGrant(g port.AccessGrant) error {
	rules, err := json.Marshal(append([]dpol.Rule{}, g.Rules...))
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
		if g.Source == port.GrantRole {
			return fault.User(fault.Conflict, "err.detail.store.account_s_already_holds_role_s", map[string]string{"account": fmt.Sprint(g.Account), "role": fmt.Sprint(g.Role)}, "account %s already holds role %s", g.Account, g.Role)
		}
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

func (t *txn) DeleteExpiredGrants(now int64) (int64, error) {
	return t.exec(`DELETE FROM access_grants WHERE not_after > 0 AND not_after <= ?`, now)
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
