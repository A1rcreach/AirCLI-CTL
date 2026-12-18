// Package sqlite is the control service's own database (modernc.org/sqlite,
// pure Go): every business table — accounts, sessions, roles and their
// versions, OIDC, audit, full service specs, grants, credential and SSH
// key metadata, gateway sites, monitor findings, notifications, settings
// and the event cursor. It lives at <root>/.airctl/data/control/ctl.db, the
// control service's data directory admin install makes (0700, owned by the
// control service account; the unit's only ReadWritePaths); the file is 0600. The host agent's
// database is a different file with eight machine tables only.
package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sqliteopen"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sqlmigrate"
)

// schema creates a fresh database. There is no schema version and no
// migration: a database from another build is rebuilt by hand at deploy
// time (docs/operations/manual-migration.md).
const schema = `CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE identity_accounts(account TEXT PRIMARY KEY,
  host_user TEXT, host_uid INTEGER UNIQUE, disabled INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT '',
  totp_secret BLOB, totp_pending BLOB, totp_last_step INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
  settings_revision INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  CHECK((host_user IS NULL) = (host_uid IS NULL)));
CREATE TABLE identity_sessions(token_sha256 TEXT PRIMARY KEY, id TEXT NOT NULL UNIQUE, account TEXT NOT NULL,
  via TEXT NOT NULL, created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE INDEX identity_sessions_account ON identity_sessions(account);
CREATE TABLE identity_api_tokens(id TEXT PRIMARY KEY, token_sha256 TEXT NOT NULL UNIQUE,
  account TEXT NOT NULL REFERENCES identity_accounts(account) ON DELETE CASCADE,
  name TEXT NOT NULL, ops TEXT NOT NULL DEFAULT '[]', nodes TEXT NOT NULL DEFAULT '[]', services TEXT NOT NULL DEFAULT '[]',
  expires_at INTEGER NOT NULL DEFAULT 0, last_used_at INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE INDEX identity_api_tokens_account ON identity_api_tokens(account);
CREATE TABLE access_roles(name TEXT PRIMARY KEY, builtin INTEGER NOT NULL DEFAULT 0 CHECK(builtin IN (0,1)),
  note TEXT NOT NULL DEFAULT '', current_version INTEGER,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  CHECK((name = 'admin') = (current_version IS NULL)));
CREATE TABLE access_role_versions(
  role TEXT NOT NULL REFERENCES access_roles(name) ON DELETE CASCADE,
  version INTEGER NOT NULL CHECK(version > 0),
  rules TEXT NOT NULL,
  digest TEXT NOT NULL,
  source TEXT NOT NULL CHECK(source IN ('managed','edit','reset','rollback')),
  template_digest TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(role, version));
CREATE TRIGGER access_role_versions_immutable BEFORE UPDATE ON access_role_versions
  BEGIN SELECT RAISE(ABORT, 'role versions are immutable'); END;
CREATE TABLE access_assignments(
  account TEXT NOT NULL REFERENCES identity_accounts(account) ON DELETE CASCADE,
  role TEXT NOT NULL REFERENCES access_roles(name),
  PRIMARY KEY(account, role));
CREATE INDEX access_assignments_role ON access_assignments(role);
INSERT INTO meta(key,value) VALUES('authz_revision','0');
CREATE TRIGGER authz_role_created AFTER INSERT ON access_roles
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_role_deleted AFTER DELETE ON access_roles
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_version_published AFTER INSERT ON access_role_versions
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_assigned AFTER INSERT ON access_assignments
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_unassigned AFTER DELETE ON access_assignments
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_account_changed AFTER UPDATE ON identity_accounts
  WHEN OLD.disabled IS NOT NEW.disabled OR OLD.host_user IS NOT NEW.host_user
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_account_deleted AFTER DELETE ON identity_accounts
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TABLE services(
  id TEXT NOT NULL UNIQUE,
  name TEXT PRIMARY KEY,
  home TEXT NOT NULL DEFAULT '',
  grp TEXT NOT NULL DEFAULT '',
  origin TEXT NOT NULL CHECK(origin IN ('managed','adopted','registered')),
  auto INTEGER NOT NULL DEFAULT 0 CHECK(auto IN (0,1)),
  pinned INTEGER NOT NULL DEFAULT 0 CHECK(pinned IN (0,1)),
  runtime TEXT NOT NULL CHECK(runtime IN ('systemd','docker')),
  spec TEXT NOT NULL,
  monitor TEXT NOT NULL DEFAULT '{}',
  revision INTEGER NOT NULL,
  installed INTEGER NOT NULL DEFAULT 0,
  artifact_digest TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE discovery_ignored(key TEXT PRIMARY KEY, by TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE discovery_seen(key TEXT PRIMARY KEY, first_seen INTEGER NOT NULL);
CREATE TABLE discovery_missing(service TEXT PRIMARY KEY, since INTEGER NOT NULL);
CREATE TABLE service_grants(
  service TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('run_as','sandbox')),
  spec_digest TEXT NOT NULL,
  reason TEXT NOT NULL,
  granted_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(service, kind));
CREATE TABLE compose_versions(
  service TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
  version INTEGER NOT NULL CHECK(version > 0),
  path TEXT NOT NULL,
  text TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  source TEXT NOT NULL CHECK(source IN ('import','set')),
  author TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  PRIMARY KEY(service, version));
CREATE TABLE secrets(
  name TEXT PRIMARY KEY,
  current INTEGER NOT NULL,
  revision INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL, rotated_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE secret_versions(
  name TEXT NOT NULL REFERENCES secrets(name) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('active','retiring','retired')),
  created_at INTEGER NOT NULL,
  PRIMARY KEY(name, version));
CREATE TABLE secret_bindings(
  secret TEXT NOT NULL,
  service TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
  credential TEXT NOT NULL,
  delivered INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(service, credential));
CREATE TABLE secret_redeliveries(
  secret TEXT NOT NULL,
  service TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(secret, service));
CREATE TABLE host_users(name TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('human','bot','system')), created_at INTEGER NOT NULL);
CREATE TABLE host_groups(name TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
CREATE TABLE sshkeys(host_user TEXT NOT NULL, fingerprint TEXT NOT NULL, name TEXT NOT NULL,
  public_key TEXT NOT NULL, status TEXT NOT NULL, added_by TEXT NOT NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(host_user, fingerprint));
CREATE TABLE gateway_sites(name TEXT PRIMARY KEY, site TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE gateway_applied(id INTEGER PRIMARY KEY CHECK(id=1), sites TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE gateway_placed(name TEXT PRIMARY KEY, target TEXT NOT NULL, chain TEXT NOT NULL, key_fp TEXT NOT NULL, leaf_fp TEXT NOT NULL,
  prev_target TEXT NOT NULL, prev_chain TEXT NOT NULL, prev_key_fp TEXT NOT NULL, prev_leaf_fp TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE certs(name TEXT PRIMARY KEY, source TEXT NOT NULL CHECK(source IN ('import','acme')),
  domains TEXT NOT NULL, issuer TEXT NOT NULL, not_before INTEGER NOT NULL, not_after INTEGER NOT NULL,
  fingerprint TEXT NOT NULL, chain TEXT NOT NULL, notified_for INTEGER NOT NULL DEFAULT 0, renew_after INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL);
CREATE TABLE acme_accounts(directory TEXT PRIMARY KEY, kid TEXT NOT NULL, sealed BLOB NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE monitor_findings(
  id INTEGER PRIMARY KEY,
  key TEXT NOT NULL,
  kind TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info','warning')),
  declared INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  resolved_at INTEGER NOT NULL DEFAULT 0,
  last_notified INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX monitor_findings_open ON monitor_findings(key) WHERE resolved_at = 0;
CREATE TABLE monitor_complete_scans(
  started_at INTEGER PRIMARY KEY);
CREATE TABLE monitor_scan_summaries(
  scan_id TEXT PRIMARY KEY,
  mode TEXT NOT NULL,
  complete INTEGER NOT NULL,
  started_at INTEGER NOT NULL,
  finding_count INTEGER NOT NULL,
  chunks INTEGER NOT NULL,
  resolve_before INTEGER NOT NULL DEFAULT 0);
CREATE TABLE monitor_scan_chunks(
  scan_id TEXT NOT NULL,
  idx INTEGER NOT NULL,
  total INTEGER NOT NULL,
  findings BLOB NOT NULL,
  PRIMARY KEY(scan_id, idx));
CREATE TABLE monitor_points(
  service_id TEXT NOT NULL,
  metric TEXT NOT NULL,
  at INTEGER NOT NULL,
  value REAL NOT NULL,
  PRIMARY KEY(service_id, metric, at)) WITHOUT ROWID;
CREATE TABLE access_template(role TEXT PRIMARY KEY CHECK(role='member'), digest TEXT NOT NULL, version INTEGER NOT NULL,
  added TEXT NOT NULL, dropped TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','dismissed','adopted')),
  decided_by TEXT NOT NULL DEFAULT '', decided_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE notifications(
  id INTEGER PRIMARY KEY,
  topic TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info','warning','error')),
  subject TEXT NOT NULL,
  title TEXT NOT NULL, body TEXT NOT NULL, -- JSON {key, args}
  audience_kind TEXT NOT NULL CHECK(audience_kind IN ('admins','account','role')),
  audience TEXT NOT NULL DEFAULT '',
  dedupe_key TEXT NOT NULL DEFAULT '',
  count INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL, last_at INTEGER NOT NULL,
  resolved_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX notifications_aud ON notifications(audience_kind, audience, id);
CREATE UNIQUE INDEX notifications_dedupe ON notifications(dedupe_key) WHERE dedupe_key <> '';
CREATE TABLE notification_events(event_key TEXT PRIMARY KEY,
  notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE);
CREATE TABLE notification_reads(
  notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
  account TEXT NOT NULL,
  read_at INTEGER NOT NULL,
  PRIMARY KEY(notification_id, account));
CREATE TABLE notification_deliveries(
  notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
  channel TEXT NOT NULL, state TEXT NOT NULL, error TEXT NOT NULL DEFAULT '', at INTEGER NOT NULL,
  PRIMARY KEY(notification_id, channel));
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE account_settings(account TEXT NOT NULL REFERENCES identity_accounts(account) ON DELETE CASCADE,
  key TEXT NOT NULL, value TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(account, key));
CREATE TABLE setting_policies(key TEXT PRIMARY KEY, lock TEXT, floor INTEGER,
  updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL, CHECK(lock IS NOT NULL OR floor IS NOT NULL));
CREATE TABLE audit(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL,
  phase TEXT NOT NULL CHECK(phase IN ('intent','result')),
  request_id TEXT NOT NULL, account TEXT NOT NULL, via TEXT NOT NULL, op TEXT NOT NULL, target TEXT NOT NULL, request_sha256 TEXT NOT NULL, body TEXT NOT NULL,
  decision TEXT NOT NULL, rule TEXT NOT NULL, detail TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT NOT NULL,
  exec_seq INTEGER NOT NULL DEFAULT 0,
  reason_code TEXT NOT NULL, roles TEXT NOT NULL, authz_revision INTEGER NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX audit_request ON audit(request_id, phase);
CREATE INDEX audit_target ON audit(target, seq);
CREATE INDEX audit_ts ON audit(ts);
CREATE INDEX audit_account_seq ON audit(account, seq);
CREATE TABLE event_cursor(stream TEXT PRIMARY KEY, seq INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE event_stream(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL CHECK(source IN ('agent','control')),
  source_seq INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL, subject TEXT NOT NULL, data TEXT NOT NULL);
CREATE UNIQUE INDEX event_stream_agent ON event_stream(source_seq) WHERE source='agent';
CREATE TABLE request_commits(request_id TEXT PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '');
CREATE TABLE plan_pending(request_id TEXT PRIMARY KEY, kind TEXT NOT NULL, data BLOB NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE reconcile_drift(
  service TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  drift TEXT NOT NULL,
  since INTEGER NOT NULL, checked_at INTEGER NOT NULL,
  phase TEXT NOT NULL, phase_since INTEGER NOT NULL);
CREATE TABLE node_hub(
  id INTEGER PRIMARY KEY CHECK(id=1),
  mode TEXT NOT NULL CHECK(mode IN ('off','on')),
  node_id TEXT NOT NULL DEFAULT '',
  hub_endpoint TEXT NOT NULL DEFAULT '',
  ca_cert_pem TEXT NOT NULL DEFAULT '',
  heartbeat_sec INTEGER NOT NULL,
  offline_sec INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  node_cert_pem TEXT NOT NULL DEFAULT '',
  node_key_sealed BLOB,
  hub_server_cert_pem TEXT NOT NULL DEFAULT '',
  hub_server_key_sealed BLOB,
  listen TEXT NOT NULL DEFAULT '',
  applied_gen INTEGER NOT NULL DEFAULT 0);
CREATE TABLE node_platform_keys(
  id INTEGER PRIMARY KEY CHECK(id=1),
  priv_sealed BLOB,
  ca_cert_pem TEXT NOT NULL);
CREATE TABLE nodes(
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  labels TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('joining','online','offline','revoked')),
  cert_fp TEXT NOT NULL DEFAULT '',
  prev_cert_fp TEXT NOT NULL DEFAULT '',
  public_key TEXT NOT NULL DEFAULT '',
  joined_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL DEFAULT 0,
  offline_after INTEGER NOT NULL DEFAULT 0,
  applied_gen INTEGER NOT NULL DEFAULT 0,
  pending_gen INTEGER NOT NULL DEFAULT 0,
  inventory_json TEXT NOT NULL DEFAULT '',
  inventory_as_of INTEGER NOT NULL DEFAULT 0,
  capabilities TEXT NOT NULL DEFAULT '[]');
CREATE TABLE node_tokens(
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('once','reusable')),
  label TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL DEFAULT 0,
  uses_left INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE node_desired(
  node_id TEXT PRIMARY KEY,
  generation INTEGER NOT NULL,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  intents_json TEXT NOT NULL,
  signature TEXT NOT NULL);
CREATE TABLE node_sync_jobs(
  id TEXT PRIMARY KEY,
  source_node_id TEXT NOT NULL DEFAULT '',
  targets TEXT NOT NULL,
  objects TEXT NOT NULL,
  conflict TEXT NOT NULL CHECK(conflict IN ('reject','source_wins')),
  phase TEXT NOT NULL,
  error TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  payload_sha256 TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL DEFAULT '',
  target_results TEXT NOT NULL DEFAULT '[]');
CREATE TABLE node_restore_jobs(
  id TEXT PRIMARY KEY,
  source_node_id TEXT NOT NULL,
  target_node_id TEXT NOT NULL,
  service_name TEXT NOT NULL,
  archive TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  remaps TEXT NOT NULL,
  phase TEXT NOT NULL,
  error TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  payload_json TEXT NOT NULL DEFAULT '',
  target_results TEXT NOT NULL DEFAULT '[]');
CREATE TABLE node_pending_confirms(
  job_id TEXT PRIMARY KEY,
  service TEXT NOT NULL,
  archive TEXT NOT NULL,
  content_sha256 TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  ok INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL);
CREATE TABLE sso_accounts(
  username TEXT PRIMARY KEY,
  display_name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  groups TEXT NOT NULL DEFAULT '[]',
  password_hash TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE sso_sessions(
  id_hash TEXT PRIMARY KEY,
  username TEXT NOT NULL REFERENCES sso_accounts(username) ON DELETE CASCADE,
  groups TEXT NOT NULL DEFAULT '[]',
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL);
CREATE INDEX sso_sessions_exp ON sso_sessions(expires_at);
CREATE TABLE sso_keys(
  id TEXT PRIMARY KEY,
  pub BLOB NOT NULL,
  priv_sealed BLOB NOT NULL,
  created_at INTEGER NOT NULL DEFAULT 0,
  retired_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE sso_verify_keys(
  id TEXT PRIMARY KEY,
  pub BLOB NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE sso_oidc_keys(
  id TEXT PRIMARY KEY,
  alg TEXT NOT NULL CHECK(alg IN ('EdDSA','ES256','RS256')),
  sealed BLOB NOT NULL,
  public BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  retired_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE sso_oidc_clients(
  id TEXT PRIMARY KEY,
  sign_alg TEXT NOT NULL DEFAULT 'EdDSA' CHECK(sign_alg IN ('EdDSA','ES256','RS256')),
  secret_sha256 TEXT NOT NULL DEFAULT '',
  redirect_uris TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL);
CREATE TABLE sso_oidc_codes(
  code_sha256 TEXT PRIMARY KEY,
  client TEXT NOT NULL,
  username TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  challenge TEXT NOT NULL,
  scope TEXT NOT NULL,
  nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL);
CREATE TABLE jit_grants(
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  account TEXT NOT NULL,
  host_user TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL CHECK(state IN ('active','revoked','expired')),
  ttl_seconds INTEGER NOT NULL,
  granted_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX jit_grants_exp ON jit_grants(state, expires_at);
CREATE TABLE node_telemetry_1m(
  node_id TEXT NOT NULL,
  bucket_ts INTEGER NOT NULL,
  cpu_avg REAL NOT NULL,
  mem_used INTEGER NOT NULL,
  mem_total INTEGER NOT NULL,
  disk_used INTEGER NOT NULL,
  net_rx_bps REAL NOT NULL,
  net_tx_bps REAL NOT NULL,
  PRIMARY KEY(node_id, bucket_ts));
CREATE TABLE node_traffic_monthly(
  node_id TEXT NOT NULL,
  month TEXT NOT NULL,
  rx_bytes INTEGER NOT NULL DEFAULT 0,
  tx_bytes INTEGER NOT NULL DEFAULT 0,
  last_rx INTEGER NOT NULL DEFAULT 0,
  last_tx INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(node_id, month));
`

// Tables are the tables of a fresh CTL database, in creation order.
var Tables = []string{"meta", "identity_accounts", "identity_sessions", "identity_api_tokens", "access_roles", "access_role_versions", "access_assignments", "services", "discovery_ignored", "discovery_seen", "discovery_missing", "service_grants", "compose_versions",
	"secrets", "secret_versions", "secret_bindings", "secret_redeliveries", "host_users", "host_groups", "sshkeys", "gateway_sites", "gateway_applied", "gateway_placed", "certs", "acme_accounts",
	"monitor_findings", "monitor_complete_scans", "monitor_scan_summaries", "monitor_scan_chunks", "monitor_points", "access_template", "notifications", "notification_events", "notification_reads", "notification_deliveries", "settings", "account_settings", "setting_policies", "audit", "event_cursor", "event_stream", "request_commits", "plan_pending", "reconcile_drift", "node_hub", "node_platform_keys", "nodes", "node_tokens", "node_desired", "node_sync_jobs", "node_restore_jobs", "node_pending_confirms", "sso_accounts", "sso_sessions", "sso_keys", "sso_verify_keys", "sso_oidc_keys", "sso_oidc_clients", "sso_oidc_codes", "jit_grants", "node_telemetry_1m", "node_traffic_monthly"}

const ctlSchemaVersion = 8

var ctlMigrations = []sqlmigrate.Migration{
	{Version: 1, Name: "baseline", SQL: ""},
	{Version: 2, Name: "audit-indexes", SQL: `CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS audit_account_seq ON audit(account, seq);`},
	{Version: 3, Name: "drop-node-restore-chunks", SQL: `DROP TABLE IF EXISTS node_restore_chunks;`},
	{Version: 4, Name: "sso-domain-tables", SQL: `CREATE TABLE IF NOT EXISTS sso_accounts(
  username TEXT PRIMARY KEY,
  display_name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  groups TEXT NOT NULL DEFAULT '[]',
  password_hash TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sso_sessions(
  id_hash TEXT PRIMARY KEY,
  username TEXT NOT NULL REFERENCES sso_accounts(username) ON DELETE CASCADE,
  groups TEXT NOT NULL DEFAULT '[]',
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS sso_sessions_exp ON sso_sessions(expires_at);
CREATE TABLE IF NOT EXISTS sso_keys(
  id TEXT PRIMARY KEY CHECK(id='ticket'),
  pub BLOB NOT NULL,
  priv_sealed BLOB NOT NULL);`},
	{Version: 5, Name: "jit-grants", SQL: `CREATE TABLE IF NOT EXISTS jit_grants(
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  account TEXT NOT NULL,
  host_user TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL CHECK(state IN ('active','revoked','expired')),
  ttl_seconds INTEGER NOT NULL,
  granted_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS jit_grants_exp ON jit_grants(state, expires_at);`},
	{Version: 6, Name: "node-prev-cert-and-applied-gen", SQL: `ALTER TABLE node_hub ADD COLUMN applied_gen INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN prev_cert_fp TEXT NOT NULL DEFAULT '';`},
	{Version: 7, Name: "dual-domain-auth-isolation", SQL: `DROP TABLE IF EXISTS identity_oidc_codes;
DROP TABLE IF EXISTS identity_oidc_clients;
DROP TABLE IF EXISTS identity_oidc_keys;
CREATE TABLE IF NOT EXISTS identity_api_tokens(
  id TEXT PRIMARY KEY, token_sha256 TEXT NOT NULL UNIQUE,
  account TEXT NOT NULL REFERENCES identity_accounts(account) ON DELETE CASCADE,
  name TEXT NOT NULL, ops TEXT NOT NULL DEFAULT '[]', nodes TEXT NOT NULL DEFAULT '[]', services TEXT NOT NULL DEFAULT '[]',
  expires_at INTEGER NOT NULL DEFAULT 0, last_used_at INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS identity_api_tokens_account ON identity_api_tokens(account);
ALTER TABLE sso_accounts ADD COLUMN failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sso_accounts ADD COLUMN locked_until INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS sso_keys_new(id TEXT PRIMARY KEY, pub BLOB NOT NULL, priv_sealed BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, retired_at INTEGER NOT NULL DEFAULT 0);
INSERT INTO sso_keys_new(id,pub,priv_sealed,created_at,retired_at) SELECT id,pub,priv_sealed,0,0 FROM sso_keys;
DROP TABLE sso_keys;
ALTER TABLE sso_keys_new RENAME TO sso_keys;
CREATE TABLE IF NOT EXISTS sso_verify_keys(id TEXT PRIMARY KEY, pub BLOB NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sso_oidc_keys(id TEXT PRIMARY KEY, alg TEXT NOT NULL CHECK(alg IN ('EdDSA','ES256','RS256')), sealed BLOB NOT NULL, public BLOB NOT NULL, created_at INTEGER NOT NULL, retired_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sso_oidc_clients(id TEXT PRIMARY KEY, sign_alg TEXT NOT NULL DEFAULT 'EdDSA' CHECK(sign_alg IN ('EdDSA','ES256','RS256')), secret_sha256 TEXT NOT NULL DEFAULT '', redirect_uris TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sso_oidc_codes(code_sha256 TEXT PRIMARY KEY, client TEXT NOT NULL, username TEXT NOT NULL, redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, scope TEXT NOT NULL, nonce TEXT NOT NULL, expires_at INTEGER NOT NULL);`},
	{Version: 8, Name: "node-telemetry-rollups", SQL: `CREATE TABLE IF NOT EXISTS node_telemetry_1m(node_id TEXT NOT NULL, bucket_ts INTEGER NOT NULL, cpu_avg REAL NOT NULL, mem_used INTEGER NOT NULL, mem_total INTEGER NOT NULL, disk_used INTEGER NOT NULL, net_rx_bps REAL NOT NULL, net_tx_bps REAL NOT NULL, PRIMARY KEY(node_id, bucket_ts));
CREATE TABLE IF NOT EXISTS node_traffic_monthly(node_id TEXT NOT NULL, month TEXT NOT NULL, rx_bytes INTEGER NOT NULL DEFAULT 0, tx_bytes INTEGER NOT NULL DEFAULT 0, last_rx INTEGER NOT NULL DEFAULT 0, last_tx INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL, PRIMARY KEY(node_id, month));`},
}

// DB is the control service's database with separated write and read pools.
type DB struct {
	db *sql.DB
	ro *sql.DB
}

// Open opens the database at path, creating it when the directory has
// none: the schema, the built-in roles and keyID (the ID of the master
// key the rows are sealed under, port.SealedRepo) in one transaction. The directory must be private to its owner (no group or other
// bits) and so must an existing file: the database holds password
// hashes, session token hashes and sealed key material.
func Open(path, keyID string) (*DB, error) {
	if !sqliteopen.IsMemory(path) {
		if err := private(filepath.Dir(path), true); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return nil, fmt.Errorf("ctl database: %w", err)
		}
		_ = f.Close()
		if err := private(path, false); err != nil {
			return nil, err
		}
	}
	db, err := sqliteopen.OpenWriter(path)
	if err != nil {
		return nil, err
	}
	s := &DB{db: db, ro: db}
	if err := s.create(path, keyID); err != nil {
		_ = db.Close()
		return nil, err
	}
	ro, err := sqliteopen.OpenReader(path, db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	s.ro = ro
	return s, nil
}

// Snapshot writes a consistent 0600 hot copy of ctl.db to dst.
func (s *DB) Snapshot(ctx context.Context, dst string) error {
	return sqliteopen.Snapshot(ctx, s.db, dst)
}

// private refuses a path that group or others can reach.
func private(p string, dir bool) error {
	st, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("ctl database: %w", err)
	}
	if st.IsDir() != dir || st.Mode().Perm()&0o077 != 0 {
		want := "a file with mode 0600"
		if dir {
			want = "a directory with mode 0700"
		}
		return fault.New(fault.SafetyCheck, "ctl database: %s must be %s, not %s", p, want, st.Mode())
	}
	return nil
}

// Close closes the database.
func (s *DB) Close() error {
	var err1 error
	if s.ro != nil && s.ro != s.db {
		err1 = s.ro.Close()
	}
	err2 := s.db.Close()
	if err2 != nil {
		return err2
	}
	return err1
}

func (s *DB) create(dbPath, keyID string) error {
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='meta'`).Scan(&n); err != nil {
		return err
	}
	if n == 1 {
		snapDir, dbBase := "", ""
		if !sqliteopen.IsMemory(dbPath) {
			snapDir = filepath.Join(filepath.Dir(dbPath), "upgrades")
			dbBase = filepath.Base(dbPath)
		}
		return sqlmigrate.Apply(context.Background(), s.db, ctlSchemaVersion, ctlMigrations, snapDir, dbBase)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(schema); err != nil {
		return fmt.Errorf("create ctl schema: %w", err)
	}
	if keyID == "" {
		return fmt.Errorf("create ctl schema: no master key ID")
	}
	if err := (&txn{tx: tx}).PutMasterKeyID(keyID); err != nil {
		return fmt.Errorf("record the master key ID: %w", err)
	}
	if err := builtinRoles(&txn{tx: tx}); err != nil {
		return fmt.Errorf("create the built-in roles: %w", err)
	}
	if err := sqlmigrate.Stamp(tx, ctlSchemaVersion); err != nil {
		return fmt.Errorf("stamp ctl schema version: %w", err)
	}
	return tx.Commit()
}
