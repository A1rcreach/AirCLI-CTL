// Package audit writes and reads the control service's audit chain. Writing
// is fail-closed: the dispatcher refuses a request whose intent record
// cannot be written.
package audit

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
)

// Log is the audit chain over the CTL database.
type Log struct {
	Store port.UnitOfWork[port.AuditRepo]
	Clock clock.Clock
}

// Append chains r after the newest record in one transaction and returns
// its seq.
func (l *Log) Append(ctx context.Context, r audit.Record) (int64, error) {
	err := l.Store.Write(ctx, func(tx port.AuditRepo) error {
		last, err := tx.LastAudit()
		if err != nil {
			return err
		}
		r.Seq, r.TS, r.PrevHash = last.Seq+1, l.Clock.Now().Unix(), hashchain.Genesis
		if last.Seq > 0 {
			r.PrevHash = last.Hash
		}
		r.Hash = audit.ComputeHash(r)
		return tx.InsertAudit(r)
	})
	return r.Seq, err
}

// List returns records after seq, oldest first, at most limit.
func (l *Log) List(ctx context.Context, after int64, limit int) ([]audit.Record, error) {
	var out []audit.Record
	err := l.Store.Read(ctx, func(tx port.AuditRepo) error {
		var err error
		out, err = tx.ListAudit(after, limit)
		return err
	})
	return out, err
}

// OpenIntents returns the intents at or below upTo without a result: the
// requests a stopped control service left unsettled.
func (l *Log) OpenIntents(ctx context.Context, upTo int64) ([]audit.Record, error) {
	var out []audit.Record
	err := l.Store.Read(ctx, func(tx port.AuditRepo) error {
		var err error
		out, err = tx.OpenIntents(upTo)
		return err
	})
	return out, err
}

// Committed returns the request's committed ctl.db write whose result is
// not audited yet.
func (l *Log) Committed(ctx context.Context, requestID string) (port.Commit, error) {
	var c port.Commit
	err := l.Store.Read(ctx, func(tx port.AuditRepo) error {
		var err error
		c, err = tx.Committed(requestID)
		return err
	})
	return c, err
}

// Verify checks the whole chain in bounded chunks.
func (l *Log) Verify(ctx context.Context) (head string, err error) {
	const chunkSize = 1000
	var after int64
	prev := hashchain.Genesis
	for {
		rs, err := l.List(ctx, after, chunkSize)
		if err != nil {
			return "", err
		}
		if len(rs) == 0 {
			break
		}
		for _, r := range rs {
			if r.Seq != after+1 || r.PrevHash != prev || audit.ComputeHash(r) != r.Hash {
				return prev, fault.User(fault.Internal, "err.detail.audit.chain_broken_at_seq", map[string]string{"seq": fmt.Sprint(r.Seq)}, "audit chain broken at seq %d", r.Seq)
			}
			prev = r.Hash
			after = r.Seq
		}
		if len(rs) < chunkSize {
			break
		}
	}
	return prev, nil
}
