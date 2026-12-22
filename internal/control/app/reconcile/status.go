package reconcile

import (
	"fmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// status implements reconcile.status: the drift the last pass persisted,
// without observing anything (cheap; plan observes afresh). Drifted is
// the drift count the health views show.
func (m *Module) status(c *module.Call) (any, error) {
	p := c.Params.(*api.ReconcilePlanParams)
	want := map[string]bool{}
	for _, n := range p.Services {
		if err := validate.ServiceName(n); err != nil {
			return nil, err
		}
		want[n] = true
	}
	if len(p.Services) > 0 && m.ServiceFacts != nil && m.CanShow != nil {
		facts, err := m.ServiceFacts(c.Ctx, p.Services)
		if err != nil {
			return nil, err
		}
		byName := make(map[string]policy.Resource, len(facts))
		for _, f := range facts {
			byName[f.Name] = f.Resource
		}
		for _, n := range p.Services {
			if r, ok := byName[n]; ok && !m.CanShow(c.Ctx, c.Caller, r) {
				return nil, fault.User(fault.NotFound, "err.detail.service.service_drift_state_reconciled_yet", map[string]string{"service": fmt.Sprint(n)}, "service %s has no drift state (not reconciled yet)", n)
			}
		}
	}
	res := api.ReconcileStatusResult{Services: []api.DriftStatus{}}
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		all, err := tx.ListDrift()
		if err != nil {
			return err
		}
		for _, st := range all {
			if len(want) > 0 && !want[st.Service] {
				continue
			}
			delete(want, st.Service)
			res.Services = append(res.Services, api.DriftStatus{Name: st.Service, Drift: driftAPI(st.Drift), Since: st.Since, CheckedAt: st.CheckedAt})
			if len(st.Drift) > 0 {
				res.Drifted++
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for n := range want {
		return nil, fault.User(fault.NotFound, "err.detail.service.service_drift_state_reconciled_yet", map[string]string{"service": fmt.Sprint(n)}, "service %s has no drift state (not reconciled yet)", n)
	}
	return res, nil
}
