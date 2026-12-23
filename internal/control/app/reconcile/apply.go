package reconcile

import (
	"fmt"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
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

var intents = map[string]api.Intent{dr.ActStart: api.IntentServiceStart, dr.ActStop: api.IntentServiceStop,
	dr.ActEnable: api.IntentServiceEnable, dr.ActDisable: api.IntentServiceDisable}

// apply implements reconcile.apply (admin): the plan must still describe
// the actual state — every service fingerprint is recomputed and compared.
func (m *Module) apply(c module.TypedCall[api.ReconcileApplyParams]) (any, error) {
	id := c.Params.PlanID
	if !planIDRe.MatchString(id) {
		return nil, fault.User(fault.Invalid, "err.detail.service.invalid_plan_id", map[string]string{"id": fmt.Sprint(id)}, "invalid plan id %q", id)
	}
	sp, ok := m.take(id)
	if !ok {
		return nil, fault.User(fault.NotFound, "err.detail.service.plan_exist_expired_plans_live_across", map[string]string{"plan": fmt.Sprint(id), "live": fmt.Sprint(m.ttl())}, "plan %s does not exist or expired (plans live %s and not across restarts of the control service); run reconcile plan", id, m.ttl())
	}
	subs, err := m.snapshot(c.Ctx, sp.scope)
	if err != nil {
		return nil, fault.User(fault.Conflict, "err.detail.service.plan_no_longer_applies", map[string]string{"plan": fmt.Sprint(id)}, "plan %s no longer applies: %v", id, err)
	}
	if d := digest(subs); d != sp.digest {
		return nil, fault.User(fault.Conflict, "err.detail.service.actual_state_changed_since_plan_made", map[string]string{"plan": fmt.Sprint(id), "digest": fmt.Sprint(sp.digest[:12]), "now": fmt.Sprint(d[:12])}, "actual state changed since plan %s was made (digest %s, now %s); nothing was changed, run reconcile plan again", id, sp.digest[:12], d[:12])
	}
	res := api.ApplyResult{PlanID: id, Applied: []api.Correction{}}
	var fix []fix
	reported := 0
	for _, s := range subs {
		acts := actions(s.drift, dr.PermitApply)
		reported += len(s.drift) - len(acts)
		if len(acts) > 0 {
			fix = append(fix, fixOf(s, acts))
		}
	}
	if len(fix) > 0 {
		opID, err := m.correct(c.Call, "apply "+id, fix...)
		if err != nil {
			return nil, err
		}
		for _, f := range fix {
			res.Applied = append(res.Applied, api.Correction{Service: f.s.rec.Name, OpID: opID, Actions: f.acts})
		}
	}
	res.Text = api.Result("result.reconcile.applied", "n", fmt.Sprint(len(res.Applied)), "reported", fmt.Sprint(reported))
	return res, nil
}

// fix is the correction of one service.
type fix struct {
	s    subject
	acts []string
}

func fixOf(s subject, acts []string) fix { return fix{s: s, acts: acts} }

// correct sends the corrections as the request's one plan of unit intents
// (the host agent runs it whole or rolls it back, under the request's key),
// then checks the machine converged.
func (m *Module) correct(c *module.Call, reason string, fs ...fix) (string, error) {
	var steps []api.Step
	names := make([]string, 0, len(fs))
	for _, f := range fs {
		names = append(names, f.s.rec.Name)
		for _, a := range f.acts {
			steps = append(steps, api.Step{Intent: intents[a], Target: f.s.rec.Name, Expect: f.s.rec.Identity})
		}
	}
	subject := "reconcile " + strings.Join(names, ",")
	st, err := m.Planner.Apply(c, subject, 0, steps...)
	if err != nil {
		for _, n := range names {
			m.publish(c.Ctx, api.EventServiceCorrectionFailed, n, err.Error())
		}
		return st.OpID, err
	}
	now, err := m.Machine.StateService(c.Ctx, names)
	if err != nil {
		return st.OpID, fault.User(fault.ServiceFailed, "err.detail.service.corrected_but_result_could_observed", map[string]string{"name": fmt.Sprint(subject)}, "%s: corrected but the result could not be observed: %v", subject, err)
	}
	obs := map[string]api.ServiceObservation{}
	for _, o := range now.Services {
		obs[o.Name] = o
	}
	for _, f := range fs {
		o := obs[f.s.rec.Name]
		for _, a := range f.acts {
			if !verify(o, a) {
				err := fault.User(fault.ServiceFailed, "err.detail.service.did_not_converge", map[string]string{"name": fmt.Sprint(a), "value": fmt.Sprint(f.s.rec.Name), "other": fmt.Sprint(describe(o))}, "%s %s did not converge: %s", a, f.s.rec.Name, describe(o))
				m.publish(c.Ctx, api.EventServiceCorrectionFailed, f.s.rec.Name, err.Error())
				return st.OpID, err
			}
		}
		m.publish(c.Ctx, api.EventServiceCorrected, f.s.rec.Name, strings.Join(f.acts, ",")+" ("+reason+")")
	}
	return st.OpID, nil
}

// verify: a start leaves the service running or starting, a stop
// stopped or failed, enable and disable the unit file state.
func verify(o api.ServiceObservation, action string) bool {
	file := ""
	if n := o.Native.Systemd; n != nil {
		file = n.UnitFileState
	}
	switch action {
	case dr.ActStart:
		return o.Phase == "running" || o.Phase == "starting"
	case dr.ActStop:
		return o.Phase == "stopped" || o.Phase == "failed"
	case dr.ActEnable:
		return file == "enabled"
	default:
		return file == "disabled"
	}
}

// describe is the observed state in an error message.
func describe(o api.ServiceObservation) string {
	if n := o.Native.Systemd; n != nil {
		return o.Phase + " (" + n.ActiveState + "/" + n.SubState + ", " + n.UnitFileState + ")"
	}
	return o.Phase
}

// autoCorrect implements reconcile.correct (the reconciler's principal
// only): the service is observed again and the corrections must still be
// exactly what the auto policy permits; then they are the request's plan.
func (m *Module) autoCorrect(c module.TypedCall[api.ReconcileCorrectParams]) (any, error) {
	p := c.Params
	subs, err := m.snapshot(c.Ctx, []string{p.Service})
	if err != nil {
		return nil, err
	}
	if len(subs) != 1 {
		return nil, fault.User(fault.NotFound, "err.detail.service.is_not_reconciled", map[string]string{"service": fmt.Sprint(p.Service)}, "service %s is not reconciled", p.Service)
	}
	acts := actions(subs[0].drift, dr.PermitAuto)
	if !slices.Equal(acts, p.Actions) {
		return nil, fault.User(fault.Conflict, "err.detail.service.service_auto_policy_now_permits", map[string]string{"service": fmt.Sprint(p.Service), "permits": fmt.Sprint(acts), "value": fmt.Sprint(p.Actions)}, "service %s: the auto policy now permits %v, not %v", p.Service, acts, p.Actions)
	}
	if len(acts) == 0 {
		return nil, fault.User(fault.Invalid, "err.detail.service.no_correction_to_apply", map[string]string{"service": fmt.Sprint(p.Service)}, "service %s: no correction to apply", p.Service)
	}
	op, err := m.correct(c.Call, "auto policy", fixOf(subs[0], acts))
	return api.OpResult{OpID: op, Text: api.Result("result.reconcile.corrected", "service", p.Service, "actions", strings.Join(acts, ","))}, err
}
