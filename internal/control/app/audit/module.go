package audit

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Module answers queries over the authorization audit: the control
// service's chain of decisions (audit.authz.*). The host agent's execution
// audit is the host agent's own (audit.exec.*).
type Module struct {
	Log *Log
}

// Name is the module name.
func (m *Module) Name() string { return "audit.authz" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	sys := module.SystemResource
	auth := policy.OpMeta{Mode: policy.ModeAuthorized}
	return []module.OpDef{
		{Op: api.OpAuditAuthzList, Meta: auth, Effect: module.Read, Resource: sys, Handler: m.list},
		{Op: api.OpAuditAuthzVerify, Meta: auth, Effect: module.Read, Resource: sys, Handler: m.verify},
	}
}

// Head is the newest seq of the chain (0 when empty).
func (l *Log) Head(ctx context.Context) (int64, error) {
	var last audit.Record
	err := l.Store.Read(ctx, func(tx port.AuditRepo) error { var err error; last, err = tx.LastAudit(); return err })
	return last.Seq, err
}

// Query returns one page of the records q selects, newest first, and the
// cursor of the next page ("" after the last).
func (l *Log) Query(ctx context.Context, q api.AuditQuery) ([]audit.Record, string, error) {
	before, limit, err := q.Page()
	if err != nil {
		return nil, "", err
	}
	f := port.AuditFilter{Phase: q.Kind, User: q.Account, Op: q.Op, OpPrefix: q.OpPrefix(), Outcome: q.Outcome,
		Target: q.Target, Via: q.Via, RequestID: q.RequestID, Since: q.Since, Until: q.Until,
		Before: before, Limit: limit + 1}
	var out []audit.Record
	if err := l.Store.Read(ctx, func(tx port.AuditRepo) error { var err error; out, err = tx.QueryAudit(f); return err }); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = q.Next(out[limit-1].Seq)
	}
	return out, next, nil
}

func decisionRecord(r audit.Record) api.DecisionRecord {
	return api.DecisionRecord{Seq: r.Seq, TS: r.TS, Phase: r.Phase, RequestID: r.RequestID, Account: r.Account, Via: r.Via, Op: r.Op, Target: r.Target,
		Request: r.Request, Body: r.Body, Decision: r.Decision, Rule: r.Rule, Detail: r.Detail, ReasonCode: r.ReasonCode, Roles: r.Roles, AuthzRevision: r.AuthzRevision, Outcome: r.Outcome, Code: r.Code,
		ExecSeq: r.ExecSeq, PrevHash: r.PrevHash, Hash: r.Hash}
}

func (m *Module) list(c *module.Call) (any, error) {
	rs, next, err := m.Log.Query(c.Ctx, *c.Params.(*api.AuditQuery))
	if err != nil {
		return nil, err
	}
	out := api.AuditAuthzListResult{Records: make([]api.DecisionRecord, 0, len(rs)), NextCursor: next}
	for _, r := range rs {
		out.Records = append(out.Records, decisionRecord(r))
	}
	return out, nil
}

func (m *Module) verify(c *module.Call) (any, error) {
	rs, err := m.Log.List(c.Ctx, 0, 0)
	if err != nil {
		return nil, err
	}
	bad, head := audit.Verify(rs)
	r := api.AuditVerifyResult{Records: int64(len(rs)), OK: bad == 0, BadSeq: bad, Head: head, Text: api.Result("result.audit.intact")}
	if bad != 0 {
		r.Text = api.Result("result.audit.broken", "seq", fmt.Sprint(bad))
	}
	return r, nil
}
