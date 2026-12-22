package sqlite

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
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
		return a, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "account", "name": user}, "account %s does not exist", user)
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

// ---- identity groups and attributes ----

func (t *txn) GroupsOf(account string) ([]string, error) {
	return t.column(`SELECT group_name FROM identity_group_members WHERE account=? ORDER BY group_name`, account)
}

func (t *txn) AllGroupMembers() (map[string][]string, error) {
	rows, err := t.tx.Query(`SELECT group_name, account FROM identity_group_members ORDER BY group_name, account`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var g, a string
		if err := rows.Scan(&g, &a); err != nil {
			return nil, err
		}
		out[g] = append(out[g], a)
	}
	return out, rows.Err()
}

func (t *txn) AttrsOf(account string) (map[string]string, error) {
	rows, err := t.tx.Query(`SELECT key,value FROM identity_account_attrs WHERE account=?`, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

func (t *txn) ListGroups() ([]port.Group, error) {
	rows, err := t.tx.Query(`SELECT name,note,created_at FROM identity_groups ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []port.Group{}
	for rows.Next() {
		var g port.Group
		if err := rows.Scan(&g.Name, &g.Note, &g.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (t *txn) PutGroup(g port.Group) error {
	_, err := t.exec(`INSERT INTO identity_groups(name,note,created_at) VALUES(?,?,?)`, g.Name, g.Note, g.CreatedAt)
	if err != nil && isUniqueConstraint(err) {
		return fault.User(fault.Conflict, "err.detail.identity.group_already_exists", map[string]string{"group": fmt.Sprint(g.Name)}, "group %s already exists", g.Name)
	}
	return err
}

func (t *txn) DeleteGroup(name string) error {
	n, err := t.exec(`DELETE FROM identity_groups WHERE name=?`, name)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "group", "name": name}, "group %s does not exist", name)
	}
	return nil
}

func (t *txn) requireGroup(name string) error {
	var exists int
	if err := t.tx.QueryRow(`SELECT 1 FROM identity_groups WHERE name=?`, name).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "group", "name": name}, "group %s does not exist", name)
	} else if err != nil {
		return err
	}
	return nil
}

func (t *txn) AddGroupMember(group, account string) error {
	if err := t.requireGroup(group); err != nil {
		return err
	}
	_, err := t.exec(`INSERT INTO identity_group_members(group_name,account) VALUES(?,?)`, group, account)
	if err != nil && isUniqueConstraint(err) {
		return fault.User(fault.Conflict, "err.detail.store.s_is_already_in_group_s", map[string]string{"account": fmt.Sprint(account), "group": fmt.Sprint(group)}, "%s is already in group %s", account, group)
	}
	return err
}

func (t *txn) RemoveGroupMember(group, account string) error {
	if err := t.requireGroup(group); err != nil {
		return err
	}
	n, err := t.exec(`DELETE FROM identity_group_members WHERE group_name=? AND account=?`, group, account)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.User(fault.NotFound, "err.detail.identity.group_member_not_found", map[string]string{"account": account, "group": group}, "%s is not in group %s", account, group)
	}
	return nil
}

func (t *txn) SetAccountAttr(account, key, value string) error {
	_, err := t.exec(`INSERT INTO identity_account_attrs(account,key,value) VALUES(?,?,?)
		ON CONFLICT(account,key) DO UPDATE SET value=excluded.value`, account, key, value)
	return err
}

func (t *txn) ListAccountAttrs(account string) ([]port.AccountAttr, error) {
	rows, err := t.tx.Query(`SELECT key,value FROM identity_account_attrs WHERE account=? ORDER BY key`, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []port.AccountAttr{}
	for rows.Next() {
		var a port.AccountAttr
		if err := rows.Scan(&a.Key, &a.Value); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ---- sessions ----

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

// ---- Scoped API tokens ----

const apiTokenCols = `id,token_sha256,account,name,ops,nodes,services,expires_at,last_used_at,revoked_at,created_at`

func scanAPIToken(sc interface{ Scan(...any) error }) (port.APIToken, error) {
	var t port.APIToken
	var opsJSON, nodesJSON, svcsJSON string
	if err := sc.Scan(&t.ID, &t.TokenSHA256, &t.Account, &t.Name, &opsJSON, &nodesJSON, &svcsJSON,
		&t.ExpiresAt, &t.LastUsedAt, &t.RevokedAt, &t.CreatedAt); err != nil {
		return t, err
	}
	if err := jsonstrict.Decode([]byte(opsJSON), &t.Ops); err != nil {
		return t, err
	}
	if err := jsonstrict.Decode([]byte(nodesJSON), &t.Nodes); err != nil {
		return t, err
	}
	if err := jsonstrict.Decode([]byte(svcsJSON), &t.Services); err != nil {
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

func (t *txn) APITokenByID(id string) (port.APIToken, error) {
	tok, err := scanAPIToken(t.tx.QueryRow(`SELECT `+apiTokenCols+` FROM identity_api_tokens WHERE id=?`, id))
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
