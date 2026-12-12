package sqlite

import (
	"context"
	"database/sql"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// txn is one transaction; it implements port.Tx.
type txn struct{ tx *sql.Tx }

var _ port.Tx = (*txn)(nil)

// Read runs fn in a transaction that is always rolled back.
func (s *DB) Read(ctx context.Context, fn func(port.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(&txn{tx})
}

// Write runs fn in one write transaction, committed when fn returns nil.
func (s *DB) Write(ctx context.Context, fn func(port.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(&txn{tx}); err != nil {
		return err
	}
	return tx.Commit()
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

const auditCols = `seq,ts,phase,request_id,user,via,op,request_sha256,decision,rule,reason,outcome,code,exec_seq,prev_hash,hash`

func scanAudit(sc interface{ Scan(...any) error }) (audit.Record, error) {
	var r audit.Record
	err := sc.Scan(&r.Seq, &r.TS, &r.Phase, &r.RequestID, &r.User, &r.Via, &r.Op, &r.Request, &r.Decision, &r.Rule, &r.Reason,
		&r.Outcome, &r.Code, &r.ExecSeq, &r.PrevHash, &r.Hash)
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
	_, err := t.tx.Exec(`INSERT INTO audit(`+auditCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.Seq, r.TS, r.Phase, r.RequestID, r.User, r.Via, r.Op, r.Request, r.Decision, r.Rule, r.Reason, r.Outcome, r.Code, r.ExecSeq, r.PrevHash, r.Hash)
	return err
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
