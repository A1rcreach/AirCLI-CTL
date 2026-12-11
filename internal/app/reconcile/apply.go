package reconcile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/domain/reconcile"
)

// actor is who a correction runs for: an admin (apply) or the daemon (auto).
type actor struct {
	UID  uint32
	PID  int32
	User string
}

var daemonActor = actor{UID: 0, User: "airctld (auto policy)"}

// actions returns the executable actions permitted at level ("apply"
// accepts apply and auto items, "auto" only auto items), enable/disable
// before start/stop.
func actions(ds []dr.Drift, level string) []string {
	var files, states []string
	for _, d := range ds {
		ok := d.Permit == dr.PermitAuto || (level == dr.PermitApply && d.Permit == dr.PermitApply)
		if !ok || !dr.Executable(d.Action) {
			continue
		}
		if d.Action == dr.ActEnable || d.Action == dr.ActDisable {
			files = append(files, d.Action)
		} else {
			states = append(states, d.Action)
		}
	}
	return append(files, states...)
}

// apply implements reconcile.apply (admin): the plan must still describe
// the actual state — every service fingerprint is recomputed and compared.
func (m *Module) apply(c *kit.Call) (any, error) {
	id := c.Params.(*api.ReconcileApplyParams).PlanID
	if !planIDRe.MatchString(id) {
		return nil, kit.Invalid("invalid plan id %q", id)
	}
	sp, ok := m.take(id)
	if !ok {
		return nil, kit.NotFound("plan %s does not exist or expired (plans live %s and not across daemon restarts); run reconcile plan", id, m.ttl())
	}
	subs, _, err := m.snapshot(c.Ctx, sp.scope)
	if err != nil {
		return nil, kit.Conflict("plan %s no longer applies: %v", id, kit.Map(err))
	}
	if d := digest(subs); d != sp.digest {
		return nil, kit.Conflict("actual state changed since plan %s was made (digest %s, now %s); nothing was changed, run reconcile plan again", id, sp.digest[:12], d[:12])
	}
	who := actor{UID: c.P.UID, PID: c.P.PID, User: c.P.User}
	res := api.ApplyResult{PlanID: id, Applied: []api.Correction{}}
	reported := 0
	for _, s := range subs {
		acts := actions(s.drift, dr.PermitApply)
		reported += len(s.drift) - len(acts)
		if len(acts) == 0 {
			continue
		}
		opID, err := m.correct(c.Ctx, who, s, acts, "apply "+id)
		if c.OpID == "" {
			c.OpID = opID
		}
		if err != nil {
			return nil, kit.Errorf(api.AsError(kit.Map(err)).Code, "correcting %s (after %d earlier corrections): %v", s.rec.Name, len(res.Applied), kit.Map(err))
		}
		res.Applied = append(res.Applied, api.Correction{Service: s.rec.Name, OpID: opID, Actions: acts})
	}
	res.Message = fmt.Sprintf("%d service(s) corrected; %d item(s) are report-only", len(res.Applied), reported)
	return res, nil
}

func undoOf(action, unit string) journal.Step {
	switch action {
	case dr.ActStart:
		return journal.Step{Kind: journal.UnitStop, Unit: unit}
	case dr.ActStop:
		return journal.Step{Kind: journal.UnitStart, Unit: unit}
	case dr.ActEnable:
		return journal.Step{Kind: journal.UnitDisable, Unit: unit}
	default:
		return journal.Step{Kind: journal.UnitEnable, Unit: unit}
	}
}

func verify(st ports.UnitStatus, action string) bool {
	switch action {
	case dr.ActStart:
		return st.ActiveState == "active" || st.ActiveState == "activating"
	case dr.ActStop:
		return st.ActiveState == "inactive" || st.ActiveState == "failed"
	case dr.ActEnable:
		return st.UnitFileState == "enabled"
	default:
		return st.UnitFileState == "disabled"
	}
}

// correct runs actions on one service through the journal: begin (the
// record must not have moved) → undo persisted → act → verify live state →
// commit together with an audit record. Failures roll back and are audited.
func (m *Module) correct(ctx context.Context, who actor, s subject, acts []string, reason string) (string, error) {
	unit := s.rec.Unit
	plan := map[string]any{"unit": unit, "actions": acts, "reason": reason, "fingerprint": s.fp}
	pb, _ := json.Marshal(plan)
	sum := sha256.Sum256(pb)
	entry := audit.Entry{UID: who.UID, PID: who.PID, User: who.User, Op: "reconcile.correct",
		Request: hex.EncodeToString(sum[:]), Decision: "allow", Reason: reason + ": " + s.rec.Name + " " + strings.Join(acts, ",")}
	op, err := m.Journal.Begin(ctx, string(api.OpReconcileApply), s.rec.Name, who.UID, plan, func(tx ports.Tx) error {
		cur, err := tx.GetService(s.rec.Name)
		if err != nil {
			return err
		}
		if cur.Revision != s.rec.Revision {
			return kit.Conflict("service %s changed since it was observed", s.rec.Name)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	fail := func(cause error) (string, error) {
		err := op.Abort(ctx, cause)
		e := entry
		e.TS, e.OpID, e.Outcome, e.Code = m.Env.Now().Unix(), op.ID(), "error", string(api.AsError(kit.Map(cause)).Code)
		if werr := m.Store.Write(context.WithoutCancel(ctx), func(tx ports.Tx) error { _, err := tx.AppendAudit(e); return err }); werr != nil {
			m.logErr("audit write failed", "err", werr)
		}
		m.publish(ctx, "reconcile.failed", s.rec.Name, cause.Error())
		return op.ID(), err
	}
	undo := make([]journal.Step, 0, len(acts))
	for _, a := range acts {
		undo = append(undo, undoOf(a, unit))
	}
	if err := op.Undo(ctx, undo...); err != nil {
		return fail(err)
	}
	if err := op.Prepared(ctx); err != nil {
		return fail(err)
	}
	for _, a := range acts {
		switch a {
		case dr.ActStart:
			_, err = m.Units.Start(ctx, unit)
		case dr.ActStop:
			_, err = m.Units.Stop(ctx, unit)
		case dr.ActEnable:
			err = m.Units.Enable(ctx, unit)
		case dr.ActDisable:
			err = m.Units.Disable(ctx, unit)
		default:
			err = fmt.Errorf("action %s is not executable", a)
		}
		if err != nil {
			return fail(err)
		}
	}
	if err := op.Applied(ctx); err != nil {
		return fail(err)
	}
	st, err := m.Units.Status(ctx, unit)
	if err != nil {
		return fail(err)
	}
	for _, a := range acts {
		if !verify(st, a) {
			return fail(kit.Errorf(api.CodeUnit, "%s %s did not converge: %s/%s (%s)", a, unit, st.ActiveState, st.SubState, st.UnitFileState))
		}
	}
	err = op.Commit(ctx, func(tx ports.Tx) error {
		e := entry
		e.TS, e.OpID, e.Outcome = m.Env.Now().Unix(), op.ID(), "ok"
		_, err := tx.AppendAudit(e)
		return err
	})
	if err != nil {
		return fail(err)
	}
	m.publish(ctx, "reconcile.corrected", s.rec.Name, strings.Join(acts, ",")+" ("+reason+")")
	return op.ID(), nil
}
