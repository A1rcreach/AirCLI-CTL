package reconcile

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/domain/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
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
		return nil, fault.New(fault.NotFound, "service %s has no drift state (not reconciled yet)", n)
	}
	return res, nil
}

// Drift returns the drift the last pass recorded for name (nil when the
// service has no drift state yet).
func (m *Module) Drift(ctx context.Context, name string) ([]dr.Drift, error) {
	var out []dr.Drift
	err := m.Store.Read(ctx, func(r Repo) error {
		st, err := r.GetDrift(name)
		if errors.Is(err, fault.NotFound) {
			return nil
		}
		out = st.Drift
		return err
	})
	return out, err
}
