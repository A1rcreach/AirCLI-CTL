package reconcile

import (
	"context"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/domain/reconcile"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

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
	res := api.ApplyResult{PlanID: id, Applied: []api.Correction{}}
	reported := 0
	for _, s := range subs {
		acts := actions(s.drift, dr.PermitApply)
		reported += len(s.drift) - len(acts)
		if len(acts) == 0 {
			continue
		}
		opID, err := m.correct(c.Ctx, api.OpReconcileApply, c.Subject.UID, s, acts, "apply "+id)
		if c.OpID == "" {
			c.OpID = opID
		}
		if err != nil {
			return nil, kit.Errorf(api.AsError(kit.Map(err)).Code, "correcting %s (after %d earlier corrections): %v", s.rec.Name(), len(res.Applied), kit.Map(err))
		}
		res.Applied = append(res.Applied, api.Correction{Service: s.rec.Name(), OpID: opID, Actions: acts})
	}
	res.Message = fmt.Sprintf("%d service(s) corrected; %d item(s) are report-only", len(res.Applied), reported)
	return res, nil
}

func undoOf(action string, spec svc.Spec) journal.Step {
	kind := journal.ServiceEnable
	switch action {
	case dr.ActStart:
		kind = journal.ServiceStop
	case dr.ActStop:
		kind = journal.ServiceStart
	case dr.ActEnable:
		kind = journal.ServiceDisable
	}
	return journal.Step{Kind: kind, Backend: string(spec.Backend), Unit: spec.Unit.Name}
}

func verify(o port.Observation, action string) bool {
	switch action {
	case dr.ActStart:
		return o.ActiveState == "active" || o.ActiveState == "activating"
	case dr.ActStop:
		return o.ActiveState == "inactive" || o.ActiveState == "failed"
	case dr.ActEnable:
		return o.UnitFileState == "enabled"
	default:
		return o.UnitFileState == "disabled"
	}
}

// correctOp implements reconcile.correct: the reconciler (an internal
// subject, authorized by policy like any caller) executes the corrections
// the auto policy permits on one service, re-observed now.
func (m *Module) correctOp(c *kit.Call) (any, error) {
	p := c.Params.(*api.ReconcileCorrectParams)
	subs, _, err := m.snapshot(c.Ctx, []string{p.Name})
	if err != nil {
		return nil, err
	}
	if len(subs) != 1 {
		return nil, kit.NotFound("service %s is not reconciled", p.Name)
	}
	s := subs[0]
	if err := kit.Stale(c.Grant, s.rec.Revision); err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, a := range p.Actions {
		want[a] = true
	}
	var acts []string
	for _, a := range actions(s.drift, dr.PermitAuto) {
		if want[a] {
			acts = append(acts, a)
		}
	}
	if len(acts) == 0 {
		return api.OpResult{Message: "nothing to correct"}, nil
	}
	opID, err := m.correct(c.Ctx, api.OpReconcileCorrect, c.Subject.UID, s, acts, "auto policy")
	c.OpID = opID
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: opID, Message: "corrected " + strings.Join(acts, ",")}, nil
}

// correct runs actions on one service through the journal: begin (the
// record must not have moved) → undo persisted → act → verify live state →
// commit. Failures roll back. The dispatcher audits the request.
func (m *Module) correct(ctx context.Context, opType api.Op, uid uint32, s subject, acts []string, reason string) (string, error) {
	spec := s.rec.Spec
	unit := spec.Unit.Name
	b, err := m.Backends.For(spec.Backend)
	if err != nil {
		return "", err
	}
	plan := map[string]any{"unit": unit, "actions": acts, "reason": reason, "fingerprint": s.fp}
	op, err := m.Journal.Begin(ctx, string(opType), s.rec.Name(), uid, plan, func(tx port.Tx) error {
		cur, err := tx.GetService(s.rec.Name())
		if err != nil {
			return err
		}
		if cur.Revision != s.rec.Revision {
			return kit.Conflict("service %s changed since it was observed", s.rec.Name())
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	fail := func(cause error) (string, error) {
		err := op.Abort(ctx, cause)
		m.publish(ctx, "reconcile.failed", s.rec.Name(), cause.Error())
		return op.ID(), err
	}
	undo := make([]journal.Step, 0, len(acts))
	for _, a := range acts {
		undo = append(undo, undoOf(a, spec))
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
			_, err = b.Start(ctx, unit)
		case dr.ActStop:
			_, err = b.Stop(ctx, unit)
		case dr.ActEnable:
			err = b.SetEnabled(ctx, unit, true)
		case dr.ActDisable:
			err = b.SetEnabled(ctx, unit, false)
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
	st, err := b.Observe(ctx, spec)
	if err != nil {
		return fail(err)
	}
	for _, a := range acts {
		if !verify(st, a) {
			return fail(kit.Errorf(api.CodeUnit, "%s %s did not converge: %s/%s (%s)", a, unit, st.ActiveState, st.SubState, st.UnitFileState))
		}
	}
	if err := op.Commit(ctx, nil); err != nil {
		return fail(err)
	}
	m.publish(ctx, "reconcile.corrected", s.rec.Name(), strings.Join(acts, ",")+" ("+reason+")")
	return op.ID(), nil
}
