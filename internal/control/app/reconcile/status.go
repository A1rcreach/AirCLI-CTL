package reconcile

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// status implements reconcile.status: the drift the last pass persisted,
// without observing anything (cheap; plan observes afresh). Drifted is
// the drift count the health views show. Unnamed requests return the full
// drift list so Hub filters by Grant.Hub.Show; named hidden/missing
// services fail with NotFound.
func (m *Module) status(c module.TypedCall[api.ReconcilePlanParams]) (any, error) {
	p := c.Params
	want := map[string]bool{}
	for _, n := range p.Services {
		if err := validate.ServiceName(n); err != nil {
			return nil, err
		}
		if !c.Grant.Hub.AllowsShow(n) {
			return nil, fault.User(fault.NotFound, "err.detail.service.service_drift_state_reconciled_yet", map[string]string{"service": fmt.Sprint(n)}, "service %s has no drift state (not reconciled yet)", n)
		}
		want[n] = true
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
