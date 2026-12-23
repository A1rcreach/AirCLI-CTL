package monitor

import (
	"context"
	"fmt"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Query is the query layer: a service's series as stored, shaped by the
// domain. Pages (service.monitor.query) and alert evaluation read
// through it alike.
func (m *Module) Query(ctx context.Context, serviceID string, q dm.Query) ([]dm.Series, error) {
	names := make([]string, len(q.Metrics))
	for i, x := range q.Metrics {
		names[i] = string(x)
	}
	var pts []dm.Point
	err := m.Store.Read(ctx, func(tx Repo) error {
		rows, err := tx.ListPoints(serviceID, names, q.Since, q.Until)
		for _, r := range rows {
			pts = append(pts, dm.Point{Metric: dm.Metric(r.Metric), At: r.At, Value: r.Value})
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return dm.Shape(q, pts), nil
}

func (m *Module) query(c module.TypedCall[api.MonitorQueryParams]) (any, error) {
	p := c.Params
	recs, err := m.Services.List(c.Ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(recs, func(r recordT) bool { return r.Name() == p.Name })
	if i < 0 {
		return nil, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "service", "name": fmt.Sprint(p.Name)}, "service %s not found", p.Name)
	}
	rec := recs[i]
	q := dm.Query{Since: p.Since, Until: p.Until, Last: p.LastSeconds, Step: p.StepSeconds, Agg: dm.Agg(p.Agg)}
	for _, x := range p.Metrics {
		q.Metrics = append(q.Metrics, dm.Metric(x))
	}
	if len(q.Metrics) == 0 {
		q.Metrics = rec.Monitor.Collect.Effective(m.limits(c.Ctx)).Metrics
	}
	q, err = q.Normalize(m.Env.Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	ss, err := m.Query(c.Ctx, recordID(rec), q)
	if err != nil {
		return nil, err
	}
	res := api.MonitorQueryResult{Name: p.Name, Since: q.Since, Until: q.Until, Series: make([]api.MonitorSeries, 0, len(ss))}
	for _, s := range ss {
		w := api.MonitorSeries{Metric: string(s.Metric), Unit: s.Unit, Points: make([]api.MonitorPoint, 0, len(s.Points))}
		for _, pt := range s.Points {
			w.Points = append(w.Points, api.MonitorPoint{At: pt.At, Measure: pt.Value})
		}
		res.Series = append(res.Series, w)
	}
	return res, nil
}

// catalog is what a monitoring page offers, under the settings now.
func (m *Module) catalog(c module.TypedCall[api.Empty]) (any, error) {
	l := m.limits(c.Ctx)
	res := api.MonitorCatalogResult{Metrics: []api.MonitorMetric{}, DefaultMetrics: []string{}, Aggs: []string{}, Ops: []string{string(dm.Above), string(dm.Below)},
		Limits: api.MonitorLimits{DefaultIntervalSeconds: l.DefaultInterval, MinIntervalSeconds: l.MinInterval, MaxIntervalSeconds: dm.MaxInterval,
			DefaultRetentionDays: l.DefaultRetention, MaxRetentionDays: dm.MaxRetention, MaxAlerts: dm.MaxAlerts, MaxForSeconds: dm.MaxFor}}
	for _, d := range dm.Metrics {
		res.Metrics = append(res.Metrics, api.MonitorMetric{Name: string(d.Name), Unit: d.Unit, Source: string(d.Source), Counter: d.Counter})
	}
	for _, x := range dm.DefaultMetrics {
		res.DefaultMetrics = append(res.DefaultMetrics, string(x))
	}
	for _, a := range dm.Aggs {
		res.Aggs = append(res.Aggs, string(a))
	}
	return res, nil
}
