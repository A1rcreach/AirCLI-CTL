// Package audit keeps the host agent's execution log (exec_log): the
// dispatcher writes an intent record before a request runs (a request
// whose intent cannot be written is refused) and a result record after.
// The hash chain is listed and verified here, every record is sent to
// journald from a persisted position (at least once; a journald failure
// only warns and is retried), and requests a crash left without a result
// are settled at start from the plan journal.
package audit

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{
	Module:   "audit",
	Owns:     []string{"AuditRepo"},
	Provides: []module.Name{"audit.recorder", "audit.chain"},
}

// Repo is what the module reads and writes: the chain, and the plan
// journal's operations to settle open intents.
type Repo interface {
	port.AuditRepo
	OpByKey(key string) (port.Operation, bool, error)
}

// SyncEvery is how often new records are sent to journald.
const SyncEvery = 10 * time.Second

// Module is the audit use-case module.
type Module struct {
	Store  port.UnitOfWork[Repo]
	Sink   spi.Anchor
	syncMu sync.Mutex
	Log    *slog.Logger
}

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	auth, sys := access.OpMeta{Mode: access.ModeAuthorized}, module.SystemResource
	return []module.OpDef{
		{Op: api.OpAuditExecList, Meta: auth, Effect: module.Read, Resource: sys, Handler: m.list},
		{Op: api.OpAuditExecVerify, Meta: auth, Effect: module.Read, Resource: sys, Handler: m.verify},
		{Op: api.OpAuditExecFlush, Meta: auth, Effect: module.Read, Resource: sys, Handler: m.flush},
	}
}

// Record appends es in one transaction and returns the seq of the last
// (the dispatcher's single exec_log exit point).
func (m *Module) Record(ctx context.Context, es ...audit.Entry) (int64, error) {
	var seq int64
	err := m.Store.Write(ctx, func(r Repo) error {
		for _, e := range es {
			got, err := r.AppendAudit(e)
			if err != nil {
				return err
			}
			seq = got.Seq
		}
		return nil
	})
	return seq, err
}

// Settle writes the missing result of every intent a crash left open: a
// plan whose journal operation committed is ok (with its op id),
// anything else AIR-INTERRUPTED. Run at start, after journal recovery.
func (m *Module) Settle(ctx context.Context) (int, error) {
	n := 0
	err := m.Store.Write(ctx, func(r Repo) error {
		n = 0
		open, err := r.OpenIntents()
		if err != nil {
			return err
		}
		for _, in := range open {
			res := in
			res.Phase, res.Body, res.Outcome, res.Code = audit.Result, "", "error", string(api.CodeInterrupted)
			res.Detail = "interrupted: the host agent stopped while the request ran"
			op, ok, err := planOp(r, in)
			if err != nil {
				return err
			}
			if ok {
				res.OpID = op.ID
				if op.State == "committed" {
					res.Outcome, res.Code, res.Detail = "ok", "", in.Detail
				} else {
					res.Detail = "interrupted: plan " + op.State
				}
			}
			if _, err := r.AppendAudit(res); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// planOp finds the journal operation of a plan.apply intent by the plan's
// idempotency key (kept in the intent's redacted body).
func planOp(r Repo, in audit.Entry) (port.Operation, bool, error) {
	if in.Op != string(api.OpPlanApply) {
		return port.Operation{}, false, nil
	}
	var body struct {
		Op     api.Op   `json:"op"`
		Params api.Plan `json:"params"`
	}
	if err := jsonstrict.Decode([]byte(in.Body), &body); err != nil {
		return port.Operation{}, false, err
	}
	if body.Op != api.OpPlanApply || body.Params.Key == "" {
		return port.Operation{}, false, fmt.Errorf("plan.apply audit body is not a plan.apply document")
	}
	op, found, err := r.OpByKey(body.Params.Key)
	if err != nil {
		return port.Operation{}, false, err
	}
	return op, found, nil
}

// PlanSeq is the seq of the audit record of the plan.apply request that
// ran operation opID (0 when there is none): the exec_seq the control service
// writes into its authorization audit.
func (m *Module) PlanSeq(ctx context.Context, opID string) (int64, error) {
	var seq int64
	err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		seq, err = r.PlanAuditSeq(opID)
		return err
	})
	return seq, err
}

func toRecord(e audit.Entry) api.AuditRecord {
	return api.AuditRecord{Seq: e.Seq, TS: e.TS, UID: e.UID, PID: e.PID, Account: e.Account, Delegate: e.Delegate, Via: e.Via, Op: e.Op, Target: e.Target,
		Request: e.Request, Body: e.Body, Decision: e.Decision, Rule: e.Rule, ReasonCode: e.ReasonCode, Detail: e.Detail, Outcome: e.Outcome, Code: e.Code,
		OpID: e.OpID, RequestID: e.RequestID, Phase: e.Phase, PrevHash: e.PrevHash, Hash: e.Hash}
}

func (m *Module) list(c *module.Call) (any, error) {
	q := *c.Params.(*api.AuditQuery)
	before, limit, err := q.Page()
	if err != nil {
		return nil, err
	}
	f := port.AuditFilter{Phase: q.Kind, User: q.Account, Op: q.Op, OpPrefix: q.OpPrefix(), Outcome: q.Outcome,
		Target: q.Target, Via: q.Via, RequestID: q.RequestID, Since: q.Since, Until: q.Until,
		Before: before, Limit: limit + 1}
	var es []audit.Entry
	if err := m.Store.Read(c.Ctx, func(tx Repo) error { var err error; es, err = tx.QueryAudit(f); return err }); err != nil {
		return nil, err
	}
	out := api.AuditExecListResult{Records: make([]api.AuditRecord, 0, len(es))}
	if len(es) > limit {
		es = es[:limit]
		out.NextCursor = q.Next(es[limit-1].Seq)
	}
	for _, e := range es {
		out.Records = append(out.Records, toRecord(e))
	}
	return out, nil
}

// Verify checks the whole chain in bounded chunks so large audit logs do
// not spike memory.
func (m *Module) Verify(ctx context.Context) (api.AuditVerifyResult, error) {
	const chunkSize = 1000
	v := hashchain.NewVerifier()
	for {
		var es []audit.Entry
		if err := m.Store.Read(ctx, func(tx Repo) error {
			var err error
			es, err = tx.AuditAfter(v.LastSeq(), chunkSize)
			return err
		}); err != nil {
			return api.AuditVerifyResult{}, err
		}
		if len(es) == 0 {
			break
		}
		for _, e := range es {
			if !v.Feed(hashchain.Link{
				Seq:        e.Seq,
				Prev:       e.PrevHash,
				Hash:       e.Hash,
				Recomputed: audit.ComputeHash(e),
			}) {
				bad, head, _ := v.Result()
				return api.AuditVerifyResult{
					Records: v.Count(),
					OK:      false,
					BadSeq:  bad,
					Head:    head,
					Text:    api.Result("result.audit.broken", "seq", fmt.Sprint(bad)),
				}, nil
			}
		}
		if len(es) < chunkSize {
			break
		}
	}
	bad, head, ok := v.Result()
	if !ok {
		return api.AuditVerifyResult{
			Records: v.Count(),
			OK:      false,
			BadSeq:  bad,
			Head:    head,
			Text:    api.Result("result.audit.broken", "seq", fmt.Sprint(bad)),
		}, nil
	}
	return api.AuditVerifyResult{Records: v.Count(), OK: true, Head: head, Text: api.Result("result.audit.intact")}, nil
}

func (m *Module) verify(c *module.Call) (any, error) { return m.Verify(c.Ctx) }

// Sync sends the records after the journald position to journald and
// moves the position past each one sent (at least once: a crash between
// sending and moving repeats a record; each carries its seq).
func (m *Module) Sync(ctx context.Context) (int, error) {
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	sent := 0
	for {
		var from int64
		var es []audit.Entry
		if err := m.Store.Read(ctx, func(tx Repo) error {
			var err error
			if from, err = tx.JournaledSeq(); err != nil {
				return err
			}
			es, err = tx.AuditAfter(from, 500)
			return err
		}); err != nil {
			return sent, err
		}
		if len(es) == 0 {
			return sent, nil
		}
		last := from
		var werr error
		for _, e := range es {
			if werr = m.Sink.Write(spi.AnchorRecord{Seq: e.Seq, Phase: e.Phase, Op: e.Op, RequestID: e.RequestID, Outcome: e.Outcome, Code: e.Code, Hash: e.Hash}); werr != nil {
				break
			}
			last = e.Seq
			sent++
		}
		if last > from {
			if err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error { return tx.SetJournaledSeq(last) }); err != nil {
				return sent, err
			}
		}
		if werr != nil {
			return sent, werr
		}
	}
}

func (m *Module) flush(c *module.Call) (any, error) {
	n, err := m.Sync(c.Ctx)
	if err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.audit.exec_flushed", "n", fmt.Sprint(n)), Detail: map[string]any{"sent": n}}, nil
}

// Run sends new records to journald every interval until ctx ends; a
// failure is logged and retried at the next tick. The final send at
// shutdown is the caller's (Sync).
func (m *Module) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := m.Sync(ctx); err != nil && ctx.Err() == nil {
				m.Log.Warn("exec_log not sent to journald; retried at the next sync", "err", err)
			}
		}
	}
}
