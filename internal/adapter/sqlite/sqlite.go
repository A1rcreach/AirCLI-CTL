// Package sqlite implements port.Store on SQLite (modernc.org/sqlite, pure
// Go). The database lives in the host agent's root-only data directory (.airctl/data/host) and is opened
// by the host agent only.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/retry"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sqlmigrate"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sqlwhere"

	driver "modernc.org/sqlite"
)

// schema creates a fresh database. There is no schema version and no
// migration: a database from another build is rebuilt by hand at deploy
// time (docs/operations/manual-migration.md).
const schema = `CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
` + registryDDL + `
CREATE TABLE fs_items(
  path TEXT PRIMARY KEY,
  root TEXT NOT NULL, grp TEXT NOT NULL DEFAULT '', name TEXT NOT NULL,
  category TEXT NOT NULL CHECK(category IN ('service','explained','unregistered','group','ignored')),
  rule TEXT NOT NULL DEFAULT '',
  services TEXT NOT NULL DEFAULT '[]',
  object TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  truncated INTEGER NOT NULL DEFAULT 0,
  uid INTEGER NOT NULL, gid INTEGER NOT NULL, mode INTEGER NOT NULL, is_dir INTEGER NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  gone_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE fs_scans(
  id INTEGER PRIMARY KEY,
  mode TEXT NOT NULL CHECK(mode IN ('full','incremental','scoped','check')),
  started_at INTEGER NOT NULL, finished_at INTEGER NOT NULL DEFAULT 0,
  complete INTEGER NOT NULL DEFAULT 0,
  entries INTEGER NOT NULL DEFAULT 0, findings INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '');
CREATE TABLE operations(id TEXT PRIMARY KEY, idem_key TEXT NOT NULL DEFAULT '', type TEXT NOT NULL, subject TEXT NOT NULL,
  state TEXT NOT NULL, plan TEXT NOT NULL, undo TEXT NOT NULL DEFAULT '[]',
  principal_uid INTEGER NOT NULL, error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX operations_state ON operations(state);
CREATE UNIQUE INDEX operations_idem_key ON operations(idem_key) WHERE idem_key <> '';
CREATE TABLE exec_log(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('intent','result')), uid INTEGER NOT NULL,
  pid INTEGER NOT NULL, account TEXT NOT NULL, op TEXT NOT NULL, target TEXT NOT NULL, request_sha256 TEXT NOT NULL,
  decision TEXT NOT NULL, rule TEXT NOT NULL, reason_code TEXT NOT NULL, detail TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT NOT NULL,
  op_id TEXT NOT NULL, request_id TEXT NOT NULL, delegate TEXT NOT NULL, via TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX exec_log_request ON exec_log(request_id, phase);
CREATE INDEX exec_log_target ON exec_log(target, seq);
CREATE INDEX exec_log_ts ON exec_log(ts);
CREATE INDEX exec_log_op ON exec_log(op_id);
CREATE TABLE owned(path TEXT PRIMARY KEY, kind TEXT NOT NULL, service TEXT NOT NULL DEFAULT '',
  digest TEXT NOT NULL, content BLOB NOT NULL, drift TEXT NOT NULL DEFAULT '', since INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL);
CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, kind TEXT NOT NULL,
  subject TEXT NOT NULL, data TEXT NOT NULL);`

const hostSchemaVersion = 2

var hostMigrations = []sqlmigrate.Migration{
	{
		Version: 2,
		SQL: `CREATE INDEX IF NOT EXISTS exec_log_ts ON exec_log(ts);
CREATE INDEX IF NOT EXISTS exec_log_op ON exec_log(op_id);`,
	},
}

// DB is the SQLite store.
type DB struct {
	db *sql.DB
	ro *sql.DB
}

func isMemoryPath(path string) bool {
	return path == ":memory:" || strings.HasPrefix(path, "file::memory:") || strings.Contains(path, "mode=memory")
}

// Open opens the database at path, creating it when empty.
func Open(path string) (*DB, error) {
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &DB{db: db, ro: db}
	if err := s.create(path); err != nil {
		db.Close()
		return nil, err
	}
	if !isMemoryPath(path) {
		roDSN := "file:" + path + "?mode=ro&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=query_only(1)"
		ro, err := sql.Open("sqlite", roDSN)
		if err != nil {
			db.Close()
			return nil, err
		}
		ro.SetMaxOpenConns(8)
		ro.SetMaxIdleConns(4)
		s.ro = ro
	}
	return s, nil
}

// Close closes the database.
func (s *DB) Close() error {
	var errRO error
	if s.ro != nil && s.ro != s.db {
		errRO = s.ro.Close()
	}
	errDB := s.db.Close()
	if errDB != nil {
		return errDB
	}
	return errRO
}

// Snapshot writes a consistent copy of the database to dst (VACUUM INTO).
func (s *DB) Snapshot(dst string) error {
	_, err := s.db.Exec(`VACUUM INTO ?`, dst)
	return err
}

func (s *DB) create(path string) error {
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='meta'`).Scan(&n); err != nil {
		return err
	}
	if n == 1 {
		snap := ""
		if !isMemoryPath(path) {
			snap = path + ".pre-migrate.bak"
		}
		return sqlmigrate.Apply(context.Background(), s.db, hostSchemaVersion, hostMigrations, snap)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(schema); err != nil {
		return fmt.Errorf("create schema: %w", err)
	}
	if err := sqlmigrate.Stamp(tx, hostSchemaVersion); err != nil {
		return err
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

// Read runs fn in a read-only transaction that is rolled back afterwards.
func (s *DB) Read(ctx context.Context, fn func(port.Tx) error) error {
	var tx *sql.Tx
	err := retry.Do(ctx, busyRetry, busy, func() (err error) {
		tx, err = s.ro.BeginTx(ctx, &sql.TxOptions{ReadOnly: s.ro != s.db})
		return err
	})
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

const auditCols = `seq,ts,phase,uid,pid,account,op,target,request_sha256,decision,rule,reason_code,detail,outcome,code,op_id,request_id,delegate,via,body,prev_hash,hash`

func scanAudit(sc interface{ Scan(...any) error }) (audit.Entry, error) {
	var e audit.Entry
	err := sc.Scan(&e.Seq, &e.TS, &e.Phase, &e.UID, &e.PID, &e.Account, &e.Op, &e.Target, &e.Request, &e.Decision, &e.Rule, &e.ReasonCode, &e.Detail, &e.Outcome, &e.Code, &e.OpID, &e.RequestID, &e.Delegate, &e.Via, &e.Body, &e.PrevHash, &e.Hash)
	return e, err
}

func (t *txn) AuditHead() (int64, string, error) {
	var seq int64
	var hash string
	err := t.tx.QueryRow(`SELECT seq,hash FROM exec_log ORDER BY seq DESC LIMIT 1`).Scan(&seq, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, hashchain.Genesis, nil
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
	_, err = t.exec(`INSERT INTO exec_log(`+auditCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.Seq, e.TS, e.Phase, e.UID, e.PID, e.Account, e.Op, e.Target, e.Request, e.Decision, e.Rule, e.ReasonCode, e.Detail, e.Outcome, e.Code, e.OpID, e.RequestID, e.Delegate, e.Via, e.Body, e.PrevHash, e.Hash)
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

func (t *txn) PlanAuditSeq(opID string) (int64, error) {
	var seq int64
	err := t.tx.QueryRow(`SELECT seq FROM exec_log WHERE op='plan.apply' AND phase='result' AND op_id=? ORDER BY seq LIMIT 1`, opID).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return seq, err
}

func (t *txn) QueryAudit(f port.AuditFilter) ([]audit.Entry, error) {
	where, args := auditWhere(f)
	return t.queryAudit(`SELECT `+auditCols+` FROM exec_log`+where+` ORDER BY seq DESC LIMIT ?`, append(args, f.Limit)...)
}

// auditWhere is the condition of an audit filter.
func auditWhere(f port.AuditFilter) (string, []any) {
	w := (&sqlwhere.Where{}).Eq("phase", f.Phase).Eq("account", f.User).AnyEq(f.Outcome, "decision", "outcome").
		Eq("target", f.Target).Scoped("via", f.Via).Eq("request_id", f.RequestID).
		Cmp("ts", ">=", f.Since).Cmp("ts", "<", f.Until).Cmp("seq", "<", f.Before)
	if f.OpPrefix {
		w.Prefix("op", f.Op)
	} else {
		w.Eq("op", f.Op)
	}
	return w.SQL()
}

func (t *txn) AllAudit() ([]audit.Entry, error) {
	return t.queryAudit(`SELECT ` + auditCols + ` FROM exec_log ORDER BY seq`)
}

func (t *txn) AuditAfter(seq int64, limit int) ([]audit.Entry, error) {
	return t.queryAudit(`SELECT `+auditCols+` FROM exec_log WHERE seq>? ORDER BY seq LIMIT ?`, seq, limit)
}

func (t *txn) OpenIntents() ([]audit.Entry, error) {
	return t.queryAudit(`SELECT ` + auditCols + ` FROM exec_log i WHERE phase='intent' AND NOT EXISTS
	  (SELECT 1 FROM exec_log r WHERE r.request_id=i.request_id AND r.phase='result') ORDER BY seq`)
}

// journaledKey is the meta key of the last exec_log seq sent to journald.
const journaledKey = "exec_log.journald_seq"

func (t *txn) JournaledSeq() (int64, error) {
	var v string
	err := t.tx.QueryRow(`SELECT value FROM meta WHERE key=?`, journaledKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(v, 10, 64)
}

func (t *txn) SetJournaledSeq(seq int64) error {
	_, err := t.exec(`INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, journaledKey, strconv.FormatInt(seq, 10))
	return err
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

// ---- owned ----

const ownedCols = `path,kind,service,digest,content,drift,since`

func scanOwned(r interface{ Scan(...any) error }) (machine.Owned, error) {
	var o machine.Owned
	var kind, drift string
	err := r.Scan(&o.Path, &kind, &o.Service, &o.Digest, &o.Content, &drift, &o.Since)
	o.Kind, o.Drift = machine.Kind(kind), machine.Drift(drift)
	return o, err
}

func (t *txn) ListOwned() ([]machine.Owned, error) {
	rows, err := t.tx.Query(`SELECT ` + ownedCols + ` FROM owned ORDER BY path`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []machine.Owned
	for rows.Next() {
		o, err := scanOwned(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (t *txn) GetOwned(path string) (machine.Owned, error) {
	o, err := scanOwned(t.tx.QueryRow(`SELECT `+ownedCols+` FROM owned WHERE path=?`, path))
	if errors.Is(err, sql.ErrNoRows) {
		return o, fmt.Errorf("owned %s: %w", path, fault.NotFound)
	}
	return o, err
}

func (t *txn) PutOwned(o machine.Owned, at int64) error {
	if o.Content == nil {
		o.Content = []byte{}
	}
	_, err := t.exec(`INSERT INTO owned(path,kind,service,digest,content,drift,since,updated_at) VALUES(?,?,?,?,?,'',0,?)
		ON CONFLICT(path) DO UPDATE SET kind=excluded.kind, service=excluded.service, digest=excluded.digest,
		content=excluded.content, drift='', since=0, updated_at=excluded.updated_at`,
		o.Path, string(o.Kind), o.Service, o.Digest, o.Content, at)
	return err
}

func (t *txn) ForgetOwned(path string) error {
	_, err := t.exec(`DELETE FROM owned WHERE path=?`, path)
	return err
}

func (t *txn) SetOwnedDrift(path string, d machine.Drift, since int64) error {
	n, err := t.exec(`UPDATE owned SET drift=?, since=? WHERE path=?`, string(d), since, path)
	if err == nil && n == 0 {
		return fmt.Errorf("owned %s: %w", path, fault.NotFound)
	}
	return err
}

func (t *txn) PruneEvents(through int64) error {
	_, err := t.exec(`DELETE FROM events WHERE seq<=?`, through)
	return err
}
