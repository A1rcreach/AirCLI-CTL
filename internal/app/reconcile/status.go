package reconcile

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// status implements reconcile.status: the drift the last pass persisted,
// without observing anything (cheap; plan observes afresh).
func (m *Module) status(c *module.Call) (any, error) {
	p := c.Params.(*api.ReconcilePlanParams)
	want := map[string]bool{}
	for _, n := range p.Services {
		if err := validate.ServiceName(n); err != nil {
			return nil, err
		}
		want[n] = true
	}
	res := api.ReconcileStatusResult{Services: []api.DriftStatus{}}
	err := m.Store.Read(c.Ctx, func(tx port.Tx) error {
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
		return nil, fault.New(fault.NotFound, "service %s has no drift state (not reconciled yet)", n)
	}
	return res, nil
}
