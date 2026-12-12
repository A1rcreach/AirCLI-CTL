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

// Module answers queries over the authorization audit: the CTL
// service's chain of decisions (audit.authz.*). The daemon's execution
// audit is the daemon's own (audit.exec.*).
type Module struct {
	Log *Log
}

// Name is the module name.
func (m *Module) Name() string { return "audit.authz" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	sys := module.SystemResource
	return []module.OpDef{
		{Op: api.OpAuditAuthzList, Class: policy.AdminOnly, Effect: module.Read, Resource: sys, Handler: m.list},
		{Op: api.OpAuditAuthzVerify, Class: policy.AdminOnly, Effect: module.Read, Resource: sys, Handler: m.verify},
	}
}

// Recent returns the newest limit records, oldest first.
func (l *Log) Recent(ctx context.Context, limit int) ([]audit.Record, error) {
	var out []audit.Record
	err := l.Store.Read(ctx, func(tx port.AuditRepo) error {
		last, err := tx.LastAudit()
		if err != nil {
			return err
		}
		out, err = tx.ListAudit(max(0, last.Seq-int64(limit)), limit)
		return err
	})
	return out, err
}

func decisionRecord(r audit.Record) api.DecisionRecord {
	return api.DecisionRecord{Seq: r.Seq, TS: r.TS, Phase: r.Phase, RequestID: r.RequestID, User: r.User, Via: r.Via, Op: r.Op,
		Request: r.Request, Decision: r.Decision, Rule: r.Rule, Reason: r.Reason, ReasonCode: r.ReasonCode, Roles: r.Roles, AuthzRevision: r.AuthzRevision, Outcome: r.Outcome, Code: r.Code,
		ExecSeq: r.ExecSeq, PrevHash: r.PrevHash, Hash: r.Hash}
}

func (m *Module) list(c *module.Call) (any, error) {
	limit := c.Params.(*api.AuditAuthzListParams).Limit
	if limit <= 0 || limit > 10000 {
		limit = 100
	}
	rs, err := m.Log.Recent(c.Ctx, limit)
	out := make([]api.DecisionRecord, 0, len(rs))
	for _, r := range rs {
		out = append(out, decisionRecord(r))
	}
	return out, err
}

func (m *Module) verify(c *module.Call) (any, error) {
	rs, err := m.Log.List(c.Ctx, 0, 0)
	if err != nil {
		return nil, err
	}
	bad, head := audit.Verify(rs)
	r := api.AuditVerifyResult{Records: int64(len(rs)), OK: bad == 0, BadSeq: bad, Head: head, Message: "chain intact"}
	if bad != 0 {
		r.Message = fmt.Sprintf("chain broken at seq %d", bad)
	}
	return r, nil
}
