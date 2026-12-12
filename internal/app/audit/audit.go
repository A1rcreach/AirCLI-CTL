// Package audit records and exposes the tamper-evident audit chain
// (record, list, verify) and anchors its head in journald so a rewrite of
// the database is visible.
package audit

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{
	Module:   "audit",
	Owns:     []string{"AuditRepo"},
	Provides: []module.Name{"audit.recorder", "audit.chain"},
}

// Repo is what the module persists: the audit chain.
type Repo = port.AuditRepo

// Module is the audit use-case module.
type Module struct {
	Store  port.UnitOfWork[Repo]
	Anchor port.Anchor
	Log    *slog.Logger
}

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	sys := module.SystemResource
	return []module.OpDef{
		{Op: api.OpAuditExecList, Class: access.AdminOnly, Effect: module.Read, Resource: sys, Handler: m.list},
		{Op: api.OpAuditExecVerify, Class: access.AdminOnly, Effect: module.Read, Resource: sys, Handler: m.verify},
		{Op: api.OpAuditExecAnchor, Class: access.AdminOnly, Effect: module.Read, Resource: sys, Handler: m.anchor},
	}
}

// Record appends an entry to the chain (the dispatcher's single audit
// exit point).
// Record appends e and returns its seq.
func (m *Module) Record(ctx context.Context, e audit.Entry) (int64, error) {
	var seq int64
	err := m.Store.Write(ctx, func(r Repo) error {
		got, err := r.AppendAudit(e)
		seq = got.Seq
		return err
	})
	return seq, err
}

// PlanSeq is the seq of the audit record of the plan.apply request that
// ran operation opID (0 when there is none): the exec_seq the CTL service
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
	return api.AuditRecord{Seq: e.Seq, TS: e.TS, UID: e.UID, PID: e.PID, User: e.User, Op: e.Op,
		Request: e.Request, Decision: e.Decision, Rule: e.Rule, Reason: e.Reason, Outcome: e.Outcome, Code: e.Code,
		OpID: e.OpID, PrevHash: e.PrevHash, Hash: e.Hash}
}

func (m *Module) list(c *module.Call) (any, error) {
	p := c.Params.(*api.AuditExecListParams)
	limit := p.Limit
	if limit <= 0 || limit > 10000 {
		limit = 100
	}
	var es []audit.Entry
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		es, err = tx.ListAudit(limit)
		return err
	})
	out := make([]api.AuditRecord, 0, len(es))
	for _, e := range es {
		out = append(out, toRecord(e))
	}
	return out, err
}

// Verify checks the whole chain.
func (m *Module) Verify(ctx context.Context) (api.AuditVerifyResult, error) {
	var es []audit.Entry
	if err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		es, err = tx.AllAudit()
		return err
	}); err != nil {
		return api.AuditVerifyResult{}, err
	}
	bad, head := audit.Verify(es)
	r := api.AuditVerifyResult{Records: int64(len(es)), OK: bad == 0, BadSeq: bad, Head: head}
	if bad == 0 {
		r.Message = "chain intact"
	} else {
		r.Message = fmt.Sprintf("chain broken at seq %d", bad)
	}
	return r, nil
}

func (m *Module) verify(c *module.Call) (any, error) { return m.Verify(c.Ctx) }

// AnchorNow writes the current head to the external anchor.
func (m *Module) AnchorNow(ctx context.Context) (int64, string, error) {
	var seq int64
	var hash string
	if err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		seq, hash, err = tx.AuditHead()
		return err
	}); err != nil {
		return 0, "", err
	}
	return seq, hash, m.Anchor.Write(seq, hash)
}

func (m *Module) anchor(c *module.Call) (any, error) {
	seq, hash, err := m.AnchorNow(c.Ctx)
	if err != nil {
		return nil, err
	}
	return api.OpResult{Message: fmt.Sprintf("anchored seq %d", seq), Detail: map[string]any{"seq": seq, "hash": hash}}, nil
}

// Run anchors the head every interval (only when it moved) until ctx ends.
func (m *Module) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var last int64 = -1
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			var seq int64
			_ = m.Store.Read(ctx, func(tx Repo) error { var err error; seq, _, err = tx.AuditHead(); return err })
			if seq == last {
				continue
			}
			s, _, err := m.AnchorNow(ctx)
			if err != nil {
				m.Log.Error("audit anchor", "err", err)
				continue
			}
			last = s
		}
	}
}
