package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sqliteopen"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sqlwhere"

	driver "modernc.org/sqlite"
)

// txn is one transaction; it implements port.Tx.
type txn struct{ tx *sql.Tx }

var _ port.Tx = (*txn)(nil)

// Read runs fn in a read-only transaction that is rolled back afterwards.
func (s *DB) Read(ctx context.Context, fn func(port.Tx) error) error {
	tx, err := sqliteopen.BeginRetry(ctx, s.ro, &sql.TxOptions{ReadOnly: s.ro != s.db})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(&txn{tx})
}

// Write runs fn in one write transaction, committed when fn returns nil
// or a port.Outcome (then its error is returned after the commit). Under
// a request (port.WithRequest) it is the request's only write
// transaction (a second one is refused) and also records, in the same
// transaction, that the request committed and its outcome
// (request_commits: the fault kind and message of an Outcome, empty for
// success), until its result is audited.
func (s *DB) Write(ctx context.Context, fn func(port.Tx) error) error {
	req := port.RequestOf(ctx)
	if req != nil && req.Planned() {
		req = nil
	}
	if req != nil && !req.Claim() {
		return fault.User(fault.Internal, "err.detail.host.request_already_wrote_local_write_runs", map[string]string{"request": fmt.Sprint(req.ID)}, "request %s already wrote: a local write runs in one transaction", req.ID)
	}
	tx, err := sqliteopen.BeginRetry(ctx, s.db, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var out *port.Outcome
	if err := fn(&txn{tx}); err != nil && !errors.As(err, &out) {
		return err
	}
	if req != nil {
		kind, reason := "", ""
		if out != nil {
			kind, reason = string(fault.KindOf(out.Err)), out.Err.Error()
		}
		if _, err := tx.Exec(`INSERT INTO request_commits(request_id,kind,reason) VALUES(?,?,?)`, req.ID, kind, reason); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if out != nil {
		return out.Err
	}
	return nil
}

func isUniqueConstraint(err error) bool {
	var se *driver.Error
	if !errors.As(err, &se) {
		return false
	}
	c := se.Code()
	return c == 2067 || c == 1555 || c&0xff == 19 && strings.Contains(se.Error(), "UNIQUE")
}

func (t *txn) exec(q string, a ...any) (int64, error) {
	r, err := t.tx.Exec(q, a...)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

func (t *txn) Cursor(stream string) (int64, error) {
	var seq int64
	err := t.tx.QueryRow(`SELECT seq FROM event_cursor WHERE stream=?`, stream).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return seq, err
}

func (t *txn) PutCursor(stream string, seq, at int64) error {
	_, err := t.exec(`INSERT INTO event_cursor(stream,seq,updated_at) VALUES(?,?,?)
		ON CONFLICT(stream) DO UPDATE SET seq=excluded.seq, updated_at=excluded.updated_at`, stream, seq, at)
	return err
}

func (t *txn) AppendEvent(e port.Event) (bool, error) {
	n, err := t.exec(`INSERT OR IGNORE INTO event_stream(ts,source,source_seq,kind,subject,data) VALUES(?,?,?,?,?,?)`,
		e.TS, e.Source, e.SourceSeq, e.Kind, e.Subject, e.Data)
	return n == 1, err
}

func (t *txn) ListEvents(since int64, limit int) ([]port.Event, error) {
	return t.events(`SELECT seq,ts,source,source_seq,kind,subject,data FROM event_stream WHERE seq>? ORDER BY seq LIMIT ?`, since, limit)
}

func (t *txn) LatestEvents(since, before int64, limit int) ([]port.Event, error) {
	es, err := t.events(`SELECT seq,ts,source,source_seq,kind,subject,data FROM event_stream WHERE seq>? AND (?=0 OR seq<?) ORDER BY seq DESC LIMIT ?`, since, before, before, limit)
	slices.Reverse(es)
	return es, err
}

func (t *txn) events(query string, args ...any) ([]port.Event, error) {
	rows, err := t.tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.Event
	for rows.Next() {
		var e port.Event
		if err := rows.Scan(&e.Seq, &e.TS, &e.Source, &e.SourceSeq, &e.Kind, &e.Subject, &e.Data); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

const auditCols = `seq,ts,phase,request_id,account,via,op,target,request_sha256,body,decision,rule,detail,outcome,code,exec_seq,reason_code,roles,authz_revision,prev_hash,hash`

func scanAudit(sc interface{ Scan(...any) error }) (audit.Record, error) {
	var r audit.Record
	var roles string
	err := sc.Scan(&r.Seq, &r.TS, &r.Phase, &r.RequestID, &r.Account, &r.Via, &r.Op, &r.Target, &r.Request, &r.Body, &r.Decision, &r.Rule, &r.Detail,
		&r.Outcome, &r.Code, &r.ExecSeq, &r.ReasonCode, &roles, &r.AuthzRevision, &r.PrevHash, &r.Hash)
	if err == nil {
		err = jsonstrict.Decode([]byte(roles), &r.Roles)
	}
	return r, err
}

func (t *txn) LastAudit() (audit.Record, error) {
	r, err := scanAudit(t.tx.QueryRow(`SELECT ` + auditCols + ` FROM audit ORDER BY seq DESC LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		return audit.Record{}, nil
	}
	return r, err
}

func (t *txn) InsertAudit(r audit.Record) error {
	_, err := t.tx.Exec(`INSERT INTO audit(`+auditCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.Seq, r.TS, r.Phase, r.RequestID, r.Account, r.Via, r.Op, r.Target, r.Request, r.Body, r.Decision, r.Rule, r.Detail, r.Outcome, r.Code, r.ExecSeq,
		r.ReasonCode, rolesJSON(r.Roles), r.AuthzRevision, r.PrevHash, r.Hash)
	if err != nil || r.Phase != audit.Result {
		return err
	}
	_, err = t.tx.Exec(`DELETE FROM request_commits WHERE request_id=?`, r.RequestID)
	return err
}

func (t *txn) Committed(requestID string) (port.Commit, error) {
	c := port.Commit{Done: true}
	err := t.tx.QueryRow(`SELECT kind,reason FROM request_commits WHERE request_id=?`, requestID).Scan(&c.Kind, &c.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return port.Commit{}, nil
	}
	return c, err
}

func (t *txn) QueryAudit(f port.AuditFilter) ([]audit.Record, error) {
	where, args := auditWhere(f)
	rows, err := t.tx.Query(`SELECT `+auditCols+` FROM audit`+where+` ORDER BY seq DESC LIMIT ?`, append(args, f.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []audit.Record{}
	for rows.Next() {
		r, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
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

func (t *txn) ListAudit(after int64, limit int) ([]audit.Record, error) {
	if limit <= 0 {
		limit = -1
	}
	rows, err := t.tx.Query(`SELECT `+auditCols+` FROM audit WHERE seq > ? ORDER BY seq LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []audit.Record
	for rows.Next() {
		r, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) OpenIntents(upTo int64) ([]audit.Record, error) {
	rows, err := t.tx.Query(`SELECT `+auditCols+` FROM audit i WHERE i.phase='intent' AND i.seq <= ? AND NOT EXISTS
	  (SELECT 1 FROM audit r WHERE r.request_id=i.request_id AND r.phase='result') ORDER BY i.seq`, upTo)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []audit.Record
	for rows.Next() {
		r, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- drift ----

func scanDrift(sc interface{ Scan(...any) error }) (reconcile.State, error) {
	var st reconcile.State
	var raw string
	if err := sc.Scan(&st.Service, &st.Fingerprint, &raw, &st.Since, &st.CheckedAt, &st.Phase, &st.PhaseSince); err != nil {
		return st, err
	}
	if err := jsonstrict.Decode([]byte(raw), &st.Drift); err != nil {
		return st, fmt.Errorf("reconcile_drift %s: %w", st.Service, err)
	}
	return st, nil
}

func (t *txn) ListDrift() ([]reconcile.State, error) {
	rows, err := t.tx.Query(`SELECT service,fingerprint,drift,since,checked_at,phase,phase_since FROM reconcile_drift ORDER BY service`)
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
	_, err = t.exec(`INSERT INTO reconcile_drift(service,fingerprint,drift,since,checked_at,phase,phase_since) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(service) DO UPDATE SET fingerprint=excluded.fingerprint, drift=excluded.drift, since=excluded.since, checked_at=excluded.checked_at,
		phase=excluded.phase, phase_since=excluded.phase_since`,
		st.Service, st.Fingerprint, string(b), st.Since, st.CheckedAt, st.Phase, st.PhaseSince)
	return err
}

func (t *txn) DeleteDrift(svc string) error {
	_, err := t.exec(`DELETE FROM reconcile_drift WHERE service=?`, svc)
	return err
}

func (t *txn) PutPending(p port.Pending) error {
	_, err := t.exec(`INSERT INTO plan_pending(request_id,kind,data,created_at) VALUES(?,?,?,?)`, p.RequestID, p.Kind, p.Data, p.CreatedAt)
	return err
}

func (t *txn) GetPending(requestID string) (port.Pending, error) {
	var p port.Pending
	err := t.tx.QueryRow(`SELECT request_id,kind,data,created_at FROM plan_pending WHERE request_id=?`, requestID).Scan(&p.RequestID, &p.Kind, &p.Data, &p.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return p, fault.NotFound
	}
	return p, err
}

func (t *txn) DeletePending(requestID string) error {
	_, err := t.exec(`DELETE FROM plan_pending WHERE request_id=?`, requestID)
	return err
}

// rolesJSON is the JSON array of an audit record's role versions ([] for none).
func rolesJSON(roles []string) string {
	if roles == nil {
		roles = []string{}
	}
	b, _ := json.Marshal(roles)
	return string(b)
}
