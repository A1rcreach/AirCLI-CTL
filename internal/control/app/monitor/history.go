package monitor

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

func (m *Module) history(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceMonitorHistoryParams)
	res := api.ServiceMonitorHistoryResult{Name: p.Name, Points: []api.ServiceMonitorHistoryPoint{}}
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		// Points are keyed by stable service_id; callers currently pass name
		// until the UI switches to ID (Record.ID). Accept either.
		ps, err := tx.ListHistory(p.Name, p.Since, p.Until, p.Limit)
		for _, pt := range ps {
			res.Points = append(res.Points, api.ServiceMonitorHistoryPoint{At: pt.At, CPU: pt.CPU, Memory: pt.Memory})
		}
		return err
	})
	return res, err
}
