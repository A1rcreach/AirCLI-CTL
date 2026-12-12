// Package sqlite implements port.Store on SQLite (modernc.org/sqlite, pure
// Go). The database lives in the root-only state directory and is opened
// by the daemon only.
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/secretref"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/sshkey"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/retry"

	driver "modernc.org/sqlite"
)

// schema creates a fresh database. There is no schema version and no
// migration: a database from another build is rebuilt by hand at deploy
// time (docs/operations/manual-migration.md).
const schema = `CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE identity_accounts(user TEXT PRIMARY KEY, role TEXT NOT NULL,
  host_user TEXT, host_uid INTEGER UNIQUE, disabled INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT '',
  totp_secret BLOB, totp_pending BLOB, totp_last_step INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  CHECK((host_user IS NULL) = (host_uid IS NULL)));
CREATE INDEX identity_accounts_role ON identity_accounts(role);
CREATE TABLE identity_sessions(token_sha256 TEXT PRIMARY KEY, user TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE INDEX identity_sessions_user ON identity_sessions(user);
CREATE TABLE identity_oidc_keys(id TEXT PRIMARY KEY, alg TEXT NOT NULL CHECK(alg IN ('EdDSA','ES256','RS256')),
  sealed BLOB NOT NULL, public BLOB NOT NULL, created_at INTEGER NOT NULL, retired_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE identity_oidc_clients(id TEXT PRIMARY KEY, sign_alg TEXT NOT NULL DEFAULT 'EdDSA' CHECK(sign_alg IN ('EdDSA','ES256','RS256')),
  secret_sha256 TEXT NOT NULL DEFAULT '',
  redirect_uris TEXT NOT NULL, account TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE identity_oidc_codes(code_sha256 TEXT PRIMARY KEY, client TEXT NOT NULL, account TEXT NOT NULL,
  redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, scope TEXT NOT NULL, nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL);
CREATE TABLE settings(key TEXT PRIMARY KEY, value INTEGER NOT NULL, updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE gateway_sites(name TEXT PRIMARY KEY, site TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE policy_roles(name TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE policy_permissions(
  id INTEGER PRIMARY KEY,
  role TEXT NOT NULL REFERENCES policy_roles(name) ON DELETE CASCADE,
  ops TEXT NOT NULL,
  selector TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX policy_permissions_role ON policy_permissions(role);
CREATE TABLE services(
  name TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  origin TEXT NOT NULL CHECK(origin IN ('managed','adopted','registered')),
  backend TEXT NOT NULL CHECK(backend IN ('systemd','nohup')),
  spec TEXT NOT NULL,
  revision INTEGER NOT NULL,
  installed INTEGER NOT NULL DEFAULT 0,
  artifact_digest TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE approvals(
  service TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('run_as','sandbox')),
  spec_digest TEXT NOT NULL,
  reason TEXT NOT NULL,
  approved_by_uid INTEGER NOT NULL, approved_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(service, kind));
CREATE TABLE drift_state(
  service TEXT PRIMARY KEY REFERENCES services(name) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL,
  drift TEXT NOT NULL,
  since INTEGER NOT NULL, checked_at INTEGER NOT NULL);
CREATE TABLE secrets(
  name TEXT PRIMARY KEY,
  current INTEGER NOT NULL,
  revision INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL, rotated_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE secret_versions(
  name TEXT NOT NULL REFERENCES secrets(name) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  path TEXT NOT NULL,
  cipher_sha256 TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('active','retiring','retired')),
  created_at INTEGER NOT NULL,
  PRIMARY KEY(name, version));
CREATE TABLE secret_bindings(
  secret TEXT NOT NULL REFERENCES secrets(name),
  service TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
  credential TEXT NOT NULL,
  PRIMARY KEY(secret, service, credential));
CREATE TABLE groups(name TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
CREATE TABLE users(name TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('human','bot','system')), created_at INTEGER NOT NULL);
CREATE TABLE sshkeys(user TEXT NOT NULL, fingerprint TEXT NOT NULL, name TEXT NOT NULL,
  public_key TEXT NOT NULL, status TEXT NOT NULL, added_by TEXT NOT NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(user, fingerprint));
CREATE TABLE monitor_items(
  path TEXT PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL CHECK(category IN ('registered','unregistered','system','ignored')),
  service TEXT NOT NULL DEFAULT '',
  uid INTEGER NOT NULL, gid INTEGER NOT NULL, mode INTEGER NOT NULL, is_dir INTEGER NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  gone_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE monitor_findings(
  id INTEGER PRIMARY KEY,
  key TEXT NOT NULL,
  kind TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info','warn')),
  declared INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  resolved_at INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX monitor_findings_open ON monitor_findings(key) WHERE resolved_at = 0;
CREATE TABLE monitor_scans(
  id INTEGER PRIMARY KEY,
  mode TEXT NOT NULL CHECK(mode IN ('full','incremental','check')),
  started_at INTEGER NOT NULL, finished_at INTEGER NOT NULL DEFAULT 0,
  complete INTEGER NOT NULL DEFAULT 0,
  entries INTEGER NOT NULL DEFAULT 0, findings INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '');
CREATE TABLE notifications(
  id INTEGER PRIMARY KEY,
  topic TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info','warn','error')),
  subject TEXT NOT NULL,
  title TEXT NOT NULL, body TEXT NOT NULL,
  audience_kind TEXT NOT NULL CHECK(audience_kind IN ('admins','user','role')),
  audience TEXT NOT NULL DEFAULT '',
  dedupe_key TEXT NOT NULL DEFAULT '',
  count INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL, last_at INTEGER NOT NULL);
CREATE INDEX notifications_aud ON notifications(audience_kind, audience, id);
CREATE UNIQUE INDEX notifications_dedupe ON notifications(dedupe_key) WHERE dedupe_key <> '';
CREATE TABLE notification_reads(
  notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
  user TEXT NOT NULL,
  read_at INTEGER NOT NULL,
  PRIMARY KEY(notification_id, user));
CREATE TABLE notification_deliveries(
  notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
  channel TEXT NOT NULL, state TEXT NOT NULL, error TEXT NOT NULL DEFAULT '', at INTEGER NOT NULL,
  PRIMARY KEY(notification_id, channel));
CREATE TABLE operations(id TEXT PRIMARY KEY, idem_key TEXT NOT NULL DEFAULT '', type TEXT NOT NULL, subject TEXT NOT NULL,
  state TEXT NOT NULL, plan TEXT NOT NULL, undo TEXT NOT NULL DEFAULT '[]',
  principal_uid INTEGER NOT NULL, error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX operations_state ON operations(state);
CREATE UNIQUE INDEX operations_idem_key ON operations(idem_key) WHERE idem_key <> '';
CREATE TABLE audit(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, uid INTEGER NOT NULL,
  pid INTEGER NOT NULL, user TEXT NOT NULL, op TEXT NOT NULL, request_sha256 TEXT NOT NULL,
  decision TEXT NOT NULL, rule TEXT NOT NULL, reason TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT NOT NULL,
  op_id TEXT NOT NULL, request_id TEXT NOT NULL, delegate TEXT NOT NULL, via TEXT NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX audit_request ON audit(request_id);
CREATE TABLE events(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL,
  subject TEXT NOT NULL, data TEXT NOT NULL);`

// Seed is what a freshly created database starts with: one custom role
// permitted to operate plain services.
type Seed struct {
	// Role is a custom role created with the database, holding one
	// permission for Ops on plain services ("" = none).
	Role string
	Ops  []string
	Now  int64
}

// DB is the SQLite store.
type DB struct{ db *sql.DB }

// Open opens the database at path, creating and seeding it when empty.
func Open(path string, seed Seed) (*DB, error) {
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(FULL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &DB{db: db}
	if err := s.create(seed); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *DB) Close() error { return s.db.Close() }

// Snapshot writes a consistent copy of the database to dst (VACUUM INTO).
func (s *DB) Snapshot(dst string) error {
	_, err := s.db.Exec(`VACUUM INTO ?`, dst)
	return err
}

func (s *DB) create(seed Seed) error {
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='meta'`).Scan(&n); err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(schema); err != nil {
		return fmt.Errorf("create schema: %w", err)
	}
	t := &txn{tx: tx}
	if seed.Role != "" {
		if err := t.PutRole(access.Role{Name: seed.Role, Note: "seeded at creation", CreatedBy: "airctl", CreatedAt: seed.Now}); err != nil {
			return err
		}
		if len(seed.Ops) > 0 {
			g := access.Permission{Role: seed.Role, Ops: seed.Ops, Selector: access.ServiceSelector{PlainOnly: true},
				Note: "seeded at creation", CreatedBy: "airctl", CreatedAt: seed.Now}
			if _, err := t.AddPermission(g); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// busyRetry bounds starting a transaction while another connection holds
// the write lock: busy_timeout (5 s) already waits inside SQLite; this
// adds 3 more tries with backoff before giving up.
var busyRetry = retry.Policy{Attempts: 4, Base: 50 * time.Millisecond, Max: 500 * time.Millisecond}

// busy reports SQLITE_BUSY or SQLITE_LOCKED (any extended code).
func busy(err error) bool {
	var se *driver.Error
	if !errors.As(err, &se) {
		return false
	}
	c := se.Code() & 0xff
	return c == 5 || c == 6
}

// begin starts a transaction (BEGIN IMMEDIATE, from the DSN), retrying
// while the database is busy. Only BEGIN is retried: fn never runs twice.
func (s *DB) begin(ctx context.Context) (*sql.Tx, error) {
	var tx *sql.Tx
	err := retry.Do(ctx, busyRetry, busy, func() (err error) {
		tx, err = s.db.BeginTx(ctx, nil)
		return err
	})
	return tx, err
}

// Read runs fn in a transaction that is rolled back afterwards.
func (s *DB) Read(ctx context.Context, fn func(port.Tx) error) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(&txn{tx: tx})
}

// Write runs fn in a transaction committed when fn returns nil.
func (s *DB) Write(ctx context.Context, fn func(port.Tx) error) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	if err := fn(&txn{tx: tx}); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

type txn struct{ tx *sql.Tx }

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return fault.NotFound
	}
	return err
}

func (t *txn) exec(q string, a ...any) (int64, error) {
	r, err := t.tx.Exec(q, a...)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// ---- services ----

const svcCols = `name,kind,origin,backend,spec,revision,installed,artifact_digest,note,created_at,updated_at`

func scanService(sc interface{ Scan(...any) error }) (service.Record, error) {
	var r service.Record
	var name, kind, backend, spec string
	if err := sc.Scan(&name, &kind, &r.Origin, &backend, &spec, &r.Revision, &r.Installed, &r.ArtifactDigest, &r.Note, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return r, notFound(err)
	}
	if err := json.Unmarshal([]byte(spec), &r.Spec); err != nil {
		return r, fmt.Errorf("corrupt spec for %s: %w", name, err)
	}
	if r.Spec.Name != name || r.Spec.Kind != kind || string(r.Spec.Backend) != backend {
		return r, fmt.Errorf("corrupt service row %s: columns disagree with the spec", name)
	}
	return r, nil
}

func (t *txn) GetService(name string) (service.Record, error) {
	return scanService(t.tx.QueryRow(`SELECT `+svcCols+` FROM services WHERE name=?`, name))
}

func (t *txn) ListServices() ([]service.Record, error) {
	rows, err := t.tx.Query(`SELECT ` + svcCols + ` FROM services ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []service.Record
	for rows.Next() {
		r, err := scanService(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) PutService(r service.Record, expect int64) error {
	spec, err := json.Marshal(r.Spec)
	if err != nil {
		return err
	}
	s := r.Spec
	if expect == 0 {
		_, err := t.exec(`INSERT INTO services(`+svcCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			s.Name, s.Kind, string(r.Origin), string(s.Backend), string(spec), 1, r.Installed, r.ArtifactDigest, r.Note, r.CreatedAt, r.UpdatedAt)
		if err != nil {
			return fmt.Errorf("%w: service %s exists", fault.Conflict, s.Name)
		}
		return t.bind(s)
	}
	n, err := t.exec(`UPDATE services SET kind=?,origin=?,backend=?,spec=?,revision=?,installed=?,artifact_digest=?,note=?,updated_at=? WHERE name=? AND revision=?`,
		s.Kind, string(r.Origin), string(s.Backend), string(spec), expect+1, r.Installed, r.ArtifactDigest, r.Note, r.UpdatedAt, s.Name, expect)
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%w: service %s revision changed", fault.Conflict, s.Name)
	}
	return t.bind(s)
}

// bind replaces the secret bindings of a service with those its
// contract declares.
func (t *txn) bind(s service.Spec) error {
	if _, err := t.exec(`DELETE FROM secret_bindings WHERE service=?`, s.Name); err != nil {
		return err
	}
	for _, c := range s.Credentials {
		ref, err := secretref.Parse(c.Ref)
		if err != nil {
			return err
		}
		var one int
		if err := t.tx.QueryRow(`SELECT 1 FROM secrets WHERE name=?`, ref.Name).Scan(&one); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: credential %s of %s references secret %s, which does not exist", fault.NotFound, c.Name, s.Name, ref.Name)
			}
			return err
		}
		if _, err := t.exec(`INSERT INTO secret_bindings(secret,service,credential) VALUES(?,?,?)`, ref.Name, s.Name, c.Name); err != nil {
			return err
		}
	}
	return nil
}

func (t *txn) DeleteService(name string, expect int64) error {
	n, err := t.exec(`DELETE FROM services WHERE name=? AND revision=?`, name, expect)
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%w: service %s revision changed", fault.Conflict, name)
	}
	return nil
}

// ---- approvals ----

func (t *txn) GetApproval(svc, kind string) (service.Approval, error) {
	var a service.Approval
	err := t.tx.QueryRow(`SELECT service,kind,spec_digest,reason,approved_by_uid,approved_by,created_at FROM approvals WHERE service=? AND kind=?`, svc, kind).
		Scan(&a.Service, &a.Kind, &a.SpecDigest, &a.Reason, &a.ApprovedByUID, &a.ApprovedBy, &a.CreatedAt)
	return a, notFound(err)
}

func (t *txn) PutApproval(a service.Approval) error {
	_, err := t.exec(`INSERT INTO approvals(service,kind,spec_digest,reason,approved_by_uid,approved_by,created_at) VALUES(?,?,?,?,?,?,?)
ON CONFLICT(service,kind) DO UPDATE SET spec_digest=excluded.spec_digest,reason=excluded.reason,approved_by_uid=excluded.approved_by_uid,approved_by=excluded.approved_by,created_at=excluded.created_at`,
		a.Service, a.Kind, a.SpecDigest, a.Reason, a.ApprovedByUID, a.ApprovedBy, a.CreatedAt)
	return err
}

func (t *txn) DeleteApproval(svc, kind string) error {
	_, err := t.exec(`DELETE FROM approvals WHERE service=? AND kind=?`, svc, kind)
	return err
}

// ---- secrets ----

const secretCols = `name,current,revision,note,created_by,created_at,rotated_at`

func scanSecret(sc interface{ Scan(...any) error }) (port.SecretMeta, error) {
	var m port.SecretMeta
	err := sc.Scan(&m.Name, &m.Current, &m.Revision, &m.Note, &m.CreatedBy, &m.CreatedAt, &m.RotatedAt)
	return m, err
}

func (t *txn) GetSecret(name string) (port.SecretMeta, error) {
	m, err := scanSecret(t.tx.QueryRow(`SELECT `+secretCols+` FROM secrets WHERE name=?`, name))
	return m, notFound(err)
}

func (t *txn) ListSecrets() ([]port.SecretMeta, error) {
	rows, err := t.tx.Query(`SELECT ` + secretCols + ` FROM secrets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.SecretMeta
	for rows.Next() {
		m, err := scanSecret(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (t *txn) PutSecret(m port.SecretMeta, expect int64) error {
	if expect == 0 {
		if _, err := t.exec(`INSERT INTO secrets(`+secretCols+`) VALUES(?,?,?,?,?,?,?)`, m.Name, m.Current, 1, m.Note, m.CreatedBy, m.CreatedAt, m.RotatedAt); err != nil {
			return fmt.Errorf("%w: secret %s exists", fault.Conflict, m.Name)
		}
		return nil
	}
	n, err := t.exec(`UPDATE secrets SET current=?,revision=?,note=?,rotated_at=? WHERE name=? AND revision=?`, m.Current, expect+1, m.Note, m.RotatedAt, m.Name, expect)
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%w: secret %s changed", fault.Conflict, m.Name)
	}
	return nil
}

func (t *txn) DeleteSecret(name string, expect int64) error {
	n, err := t.exec(`DELETE FROM secrets WHERE name=? AND revision=?`, name, expect)
	if err != nil {
		return fmt.Errorf("%w: secret %s is still referenced", fault.Conflict, name)
	}
	if n != 1 {
		return fmt.Errorf("%w: secret %s changed", fault.Conflict, name)
	}
	return nil
}

func (t *txn) PutVersion(v port.SecretVersion) error {
	_, err := t.exec(`INSERT INTO secret_versions(name,version,path,cipher_sha256,state,created_at) VALUES(?,?,?,?,?,?)
		ON CONFLICT(name,version) DO UPDATE SET state=excluded.state`, v.Name, v.Version, v.Path, v.CipherSHA, v.State, v.CreatedAt)
	return err
}

func (t *txn) ListVersions(name string) ([]port.SecretVersion, error) {
	rows, err := t.tx.Query(`SELECT name,version,path,cipher_sha256,state,created_at FROM secret_versions WHERE name=? ORDER BY version`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.SecretVersion
	for rows.Next() {
		var v port.SecretVersion
		if err := rows.Scan(&v.Name, &v.Version, &v.Path, &v.CipherSHA, &v.State, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (t *txn) DeleteVersion(name string, v int) error {
	_, err := t.exec(`DELETE FROM secret_versions WHERE name=? AND version=?`, name, v)
	return err
}

func (t *txn) Bindings(name string) ([]port.SecretBinding, error) {
	rows, err := t.tx.Query(`SELECT secret,service,credential FROM secret_bindings WHERE secret=? ORDER BY service,credential`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.SecretBinding
	for rows.Next() {
		var b port.SecretBinding
		if err := rows.Scan(&b.Secret, &b.Service, &b.Credential); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ---- drift ----

func scanDrift(sc interface{ Scan(...any) error }) (reconcile.State, error) {
	var st reconcile.State
	var raw string
	if err := sc.Scan(&st.Service, &st.Fingerprint, &raw, &st.Since, &st.CheckedAt); err != nil {
		return st, err
	}
	if err := json.Unmarshal([]byte(raw), &st.Drift); err != nil {
		return st, fmt.Errorf("drift_state %s: %w", st.Service, err)
	}
	return st, nil
}

func (t *txn) GetDrift(svc string) (reconcile.State, error) {
	st, err := scanDrift(t.tx.QueryRow(`SELECT service,fingerprint,drift,since,checked_at FROM drift_state WHERE service=?`, svc))
	return st, notFound(err)
}

func (t *txn) ListDrift() ([]reconcile.State, error) {
	rows, err := t.tx.Query(`SELECT service,fingerprint,drift,since,checked_at FROM drift_state ORDER BY service`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []reconcile.State
	for rows.Next() {
		st, err := scanDrift(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func (t *txn) PutDrift(st reconcile.State) error {
	if st.Drift == nil {
		st.Drift = []reconcile.Drift{}
	}
	b, err := json.Marshal(st.Drift)
	if err != nil {
		return err
	}
	_, err = t.exec(`INSERT INTO drift_state(service,fingerprint,drift,since,checked_at) VALUES(?,?,?,?,?)
		ON CONFLICT(service) DO UPDATE SET fingerprint=excluded.fingerprint, drift=excluded.drift, since=excluded.since, checked_at=excluded.checked_at`,
		st.Service, st.Fingerprint, string(b), st.Since, st.CheckedAt)
	return err
}

func (t *txn) DeleteDrift(svc string) error {
	_, err := t.exec(`DELETE FROM drift_state WHERE service=?`, svc)
	return err
}

// ---- groups / users ----

func (t *txn) ListGroups() ([]string, error) {
	rows, err := t.tx.Query(`SELECT name FROM groups ORDER BY name`)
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

func (t *txn) HasGroup(name string) (bool, error) {
	var n int
	err := t.tx.QueryRow(`SELECT count(*) FROM groups WHERE name=?`, name).Scan(&n)
	return n == 1, err
}

func (t *txn) AddGroup(name string, ts int64) error {
	_, err := t.exec(`INSERT INTO groups(name,created_at) VALUES(?,?) ON CONFLICT(name) DO NOTHING`, name, ts)
	return err
}

func (t *txn) RemoveGroup(name string) error {
	_, err := t.exec(`DELETE FROM groups WHERE name=?`, name)
	return err
}

func (t *txn) ListUsers() ([]account.Record, error) {
	rows, err := t.tx.Query(`SELECT name,kind,created_at FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []account.Record
	for rows.Next() {
		var r account.Record
		if err := rows.Scan(&r.Name, &r.Kind, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) GetUser(name string) (account.Record, error) {
	var r account.Record
	err := t.tx.QueryRow(`SELECT name,kind,created_at FROM users WHERE name=?`, name).Scan(&r.Name, &r.Kind, &r.CreatedAt)
	return r, notFound(err)
}

func (t *txn) PutUser(r account.Record) error {
	_, err := t.exec(`INSERT INTO users(name,kind,created_at) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET kind=excluded.kind`, r.Name, r.Kind, r.CreatedAt)
	return err
}

func (t *txn) DeleteUser(name string) error {
	_, err := t.exec(`DELETE FROM users WHERE name=?`, name)
	return err
}

// ---- keys ----

const keyCols = `user,fingerprint,name,public_key,status,added_by,created_at,updated_at`

func scanKey(sc interface{ Scan(...any) error }) (sshkey.Record, error) {
	var r sshkey.Record
	err := sc.Scan(&r.User, &r.Fingerprint, &r.Name, &r.PublicKey, &r.Status, &r.AddedBy, &r.CreatedAt, &r.UpdatedAt)
	return r, notFound(err)
}

func (t *txn) ListKeys(user string) ([]sshkey.Record, error) {
	q := `SELECT ` + keyCols + ` FROM sshkeys`
	args := []any{}
	if user != "" {
		q += ` WHERE user=?`
		args = append(args, user)
	}
	rows, err := t.tx.Query(q+` ORDER BY user, created_at, fingerprint`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sshkey.Record
	for rows.Next() {
		r, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) GetKey(user, fp string) (sshkey.Record, error) {
	return scanKey(t.tx.QueryRow(`SELECT `+keyCols+` FROM sshkeys WHERE user=? AND fingerprint=?`, user, fp))
}

func (t *txn) PutKey(r sshkey.Record) error {
	_, err := t.exec(`INSERT INTO sshkeys(`+keyCols+`) VALUES(?,?,?,?,?,?,?,?)
ON CONFLICT(user,fingerprint) DO UPDATE SET name=excluded.name,public_key=excluded.public_key,status=excluded.status,added_by=excluded.added_by,updated_at=excluded.updated_at`,
		r.User, r.Fingerprint, r.Name, r.PublicKey, r.Status, r.AddedBy, r.CreatedAt, r.UpdatedAt)
	return err
}

func (t *txn) DeleteKey(user, fp string) error {
	_, err := t.exec(`DELETE FROM sshkeys WHERE user=? AND fingerprint=?`, user, fp)
	return err
}

func (t *txn) DeleteKeys(user string) error {
	_, err := t.exec(`DELETE FROM sshkeys WHERE user=?`, user)
	return err
}

// ---- policy ----

func (t *txn) ListRoles() ([]access.Role, error) {
	rows, err := t.tx.Query(`SELECT name,note,created_by,created_at FROM policy_roles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []access.Role{}
	for rows.Next() {
		var r access.Role
		if err := rows.Scan(&r.Name, &r.Note, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) Role(name string) (access.Role, error) {
	r := access.Role{Name: name}
	err := t.tx.QueryRow(`SELECT note,created_by,created_at FROM policy_roles WHERE name=?`, name).Scan(&r.Note, &r.CreatedBy, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r, fmt.Errorf("role %s: %w", name, fault.NotFound)
	}
	return r, err
}

func (t *txn) PutRole(r access.Role) error {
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

func (t *txn) ListPermissions() ([]access.Permission, error) {
	rows, err := t.tx.Query(`SELECT id,role,ops,selector,note,created_by,created_at FROM policy_permissions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []access.Permission{}
	for rows.Next() {
		var g access.Permission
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

func (t *txn) AddPermission(g access.Permission) (int64, error) {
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

// ---- operations ----

const opCols = `id,idem_key,type,subject,state,plan,undo,principal_uid,error,created_at,updated_at`

func scanOp(sc interface{ Scan(...any) error }) (port.Operation, error) {
	var o port.Operation
	err := sc.Scan(&o.ID, &o.Key, &o.Type, &o.Subject, &o.State, &o.Plan, &o.Undo, &o.PrincipalUID, &o.Error, &o.CreatedAt, &o.UpdatedAt)
	return o, notFound(err)
}

func (t *txn) InsertOp(o port.Operation) error {
	_, err := t.exec(`INSERT INTO operations(`+opCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		o.ID, o.Key, o.Type, o.Subject, o.State, o.Plan, o.Undo, o.PrincipalUID, o.Error, o.CreatedAt, o.UpdatedAt)
	return err
}

func (t *txn) UpdateOp(o port.Operation) error {
	n, err := t.exec(`UPDATE operations SET state=?,plan=?,undo=?,error=?,updated_at=? WHERE id=?`, o.State, o.Plan, o.Undo, o.Error, o.UpdatedAt, o.ID)
	if err == nil && n != 1 {
		err = fault.NotFound
	}
	return err
}

func (t *txn) GetOp(id string) (port.Operation, error) {
	return scanOp(t.tx.QueryRow(`SELECT `+opCols+` FROM operations WHERE id=?`, id))
}

func (t *txn) OpByKey(key string) (port.Operation, error) {
	return scanOp(t.tx.QueryRow(`SELECT `+opCols+` FROM operations WHERE idem_key=? AND idem_key<>''`, key))
}

func (t *txn) UnfinishedOps() ([]port.Operation, error) {
	rows, err := t.tx.Query(`SELECT ` + opCols + ` FROM operations WHERE state NOT IN ('committed','rolled_back') ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.Operation
	for rows.Next() {
		o, err := scanOp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (t *txn) CountOps() (port.OpCounts, error) {
	var c port.OpCounts
	err := t.tx.QueryRow(`SELECT count(*),
  coalesce(sum(state='committed'),0), coalesce(sum(state='rolled_back'),0),
  coalesce(sum(state NOT IN ('committed','rolled_back')),0) FROM operations`).Scan(&c.Total, &c.Committed, &c.RolledBack, &c.Unfinished)
	return c, err
}

// ---- audit ----

const auditCols = `seq,ts,uid,pid,user,op,request_sha256,decision,rule,reason,outcome,code,op_id,request_id,delegate,via,prev_hash,hash`

func scanAudit(sc interface{ Scan(...any) error }) (audit.Entry, error) {
	var e audit.Entry
	err := sc.Scan(&e.Seq, &e.TS, &e.UID, &e.PID, &e.User, &e.Op, &e.Request, &e.Decision, &e.Rule, &e.Reason, &e.Outcome, &e.Code, &e.OpID, &e.RequestID, &e.Delegate, &e.Via, &e.PrevHash, &e.Hash)
	return e, err
}

func (t *txn) AuditHead() (int64, string, error) {
	var seq int64
	var hash string
	err := t.tx.QueryRow(`SELECT seq,hash FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&seq, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, audit.Genesis, nil
	}
	return seq, hash, err
}

func (t *txn) AppendAudit(e audit.Entry) (audit.Entry, error) {
	seq, prev, err := t.AuditHead()
	if err != nil {
		return e, err
	}
	e.Seq = seq + 1
	e.PrevHash = prev
	e.Hash = audit.ComputeHash(e)
	_, err = t.exec(`INSERT INTO audit(`+auditCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.Seq, e.TS, e.UID, e.PID, e.User, e.Op, e.Request, e.Decision, e.Rule, e.Reason, e.Outcome, e.Code, e.OpID, e.RequestID, e.Delegate, e.Via, e.PrevHash, e.Hash)
	return e, err
}

func (t *txn) queryAudit(q string, a ...any) ([]audit.Entry, error) {
	rows, err := t.tx.Query(q, a...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []audit.Entry
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (t *txn) ListAudit(limit int) ([]audit.Entry, error) {
	out, err := t.queryAudit(`SELECT `+auditCols+` FROM audit ORDER BY seq DESC LIMIT ?`, limit)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, err
}

func (t *txn) AllAudit() ([]audit.Entry, error) {
	return t.queryAudit(`SELECT ` + auditCols + ` FROM audit ORDER BY seq`)
}

// ---- events ----

func (t *txn) AppendEvent(e port.Event) (port.Event, error) {
	r, err := t.tx.Exec(`INSERT INTO events(ts,kind,subject,data) VALUES(?,?,?,?)`, e.TS, e.Kind, e.Subject, e.Data)
	if err != nil {
		return e, err
	}
	e.Seq, err = r.LastInsertId()
	return e, err
}

func (t *txn) ListEvents(since int64, limit int) ([]port.Event, error) {
	rows, err := t.tx.Query(`SELECT seq,ts,kind,subject,data FROM events WHERE seq>? ORDER BY seq LIMIT ?`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.Event
	for rows.Next() {
		var e port.Event
		if err := rows.Scan(&e.Seq, &e.TS, &e.Kind, &e.Subject, &e.Data); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Exec runs raw SQL; only for tests that simulate tampering.
func (s *DB) Exec(q string, a ...any) error {
	_, err := s.db.Exec(q, a...)
	return err
}

// ---- identity ----

const accountCols = `user,role,host_user,host_uid,disabled,note,hash,totp_secret,totp_pending,totp_last_step,failures,locked_until,created_at,updated_at`

func scanAccount(sc interface{ Scan(...any) error }) (port.Account, error) {
	var a port.Account
	var hu sql.NullString
	var huid sql.NullInt64
	err := sc.Scan(&a.User, &a.Role, &hu, &huid, &a.Disabled, &a.Note, &a.Hash, &a.TOTPSecret, &a.TOTPPending, &a.TOTPLastStep,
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
	_, err := t.exec(`INSERT INTO identity_accounts(`+accountCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(user) DO UPDATE SET role=excluded.role, host_user=excluded.host_user, host_uid=excluded.host_uid,
		disabled=excluded.disabled, note=excluded.note, hash=excluded.hash, totp_secret=excluded.totp_secret,
		totp_pending=excluded.totp_pending, totp_last_step=excluded.totp_last_step, failures=excluded.failures,
		locked_until=excluded.locked_until, updated_at=excluded.updated_at`,
		a.User, a.Role, hu, huid, a.Disabled, a.Note, a.Hash, a.TOTPSecret, a.TOTPPending, a.TOTPLastStep, a.Failures, a.LockedUntil, a.CreatedAt, a.UpdatedAt)
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return fault.New(fault.Conflict, "host account %s is already bound to another account", a.HostUser)
	}
	return err
}

func (t *txn) DeleteAccount(user string) error {
	_, err := t.exec(`DELETE FROM identity_accounts WHERE user=?`, user)
	return err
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

// ---- gateway ----

func (t *txn) ListSites() ([]gateway.Site, error) {
	rows, err := t.tx.Query(`SELECT site FROM gateway_sites ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []gateway.Site
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var s gateway.Site
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			return nil, fmt.Errorf("gateway site: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (t *txn) GetSite(name string) (gateway.Site, error) {
	var raw string
	err := t.tx.QueryRow(`SELECT site FROM gateway_sites WHERE name=?`, name).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return gateway.Site{}, fmt.Errorf("gateway site %s: %w", name, fault.NotFound)
	}
	if err != nil {
		return gateway.Site{}, err
	}
	var s gateway.Site
	return s, json.Unmarshal([]byte(raw), &s)
}

func (t *txn) PutSite(s gateway.Site, at int64) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = t.exec(`INSERT INTO gateway_sites(name,site,updated_at) VALUES(?,?,?)
		ON CONFLICT(name) DO UPDATE SET site=excluded.site, updated_at=excluded.updated_at`, s.Name, string(b), at)
	return err
}

func (t *txn) DeleteSite(name string) error {
	n, err := t.exec(`DELETE FROM gateway_sites WHERE name=?`, name)
	if err == nil && n == 0 {
		return fmt.Errorf("gateway site %s: %w", name, fault.NotFound)
	}
	return err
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
