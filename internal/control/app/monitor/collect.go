package monitor

import (
	"context"
	"log/slog"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/periodic"
)

// Tick is how often the orchestrator looks for due services (the
// finest interval a setting can ask is a multiple of it).
const Tick = 5 * time.Second

// orphanEvery is how often points of deleted services are dropped.
const orphanEvery = time.Hour

// Services lists the service records: what is collected, and the
// collection and alert configuration of each.
type Services interface {
	List(ctx context.Context) ([]service.Record, error)
}

// Collector reads services through the host agent's collection layer
// (state.collect: each runtime's adapter reads its own object).
type Collector interface {
	Collect(ctx context.Context, p api.StateCollectParams) (api.StateCollectResult, error)
}

// Run is the orchestration loop: every Tick it collects the services
// whose interval passed, stores their points and evaluates their alert
// rules, until ctx ends.
func (m *Module) Run(ctx context.Context) {
	periodic.Run(ctx, Tick, m.CollectPass)
}

// targets are the services with collection on, under the settings'
// limits.
func (m *Module) targets(ctx context.Context) ([]dm.Target, []string, error) {
	recs, err := m.Services.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	l := m.limits(ctx)
	var ts []dm.Target
	ids := make([]string, 0, len(recs))
	for _, r := range recs {
		id := recordID(r)
		ids = append(ids, id)
		if r.Monitor.Collect.Enabled {
			ts = append(ts, dm.Target{ServiceID: id, Name: r.Name(), Collect: r.Monitor.Collect.Effective(l), Alerts: r.Monitor.Alerts})
		}
	}
	return ts, ids, nil
}

// CollectPass is one orchestration step: the due services are read in
// batches (with resource samples only where a metric needs one), their
// points stored and pruned to their retention, then their rules judged
// on the stored series.
func (m *Module) CollectPass(ctx context.Context) {
	if m.Services == nil || m.Collector == nil {
		return
	}
	ts, ids, err := m.targets(ctx)
	if err != nil {
		slog.Default().Error("monitor collect: list", "err", err)
		return
	}
	now := m.Env.Now().UnixMilli()
	m.mu.Lock()
	due := dm.Due(now, ts, m.last)
	m.mu.Unlock()
	for _, sampled := range []bool{true, false} {
		var batch []dm.Target
		for _, t := range due {
			if t.Collect.Sampled() == sampled {
				batch = append(batch, t)
			}
		}
		for len(batch) > 0 {
			n := min(len(batch), api.MaxCollect)
			m.collectBatch(ctx, batch[:n], sampled, now)
			batch = batch[n:]
		}
	}
	m.evaluate(ctx, due, now)
	m.dropOrphans(ctx, ids, now)
}

func (m *Module) collectBatch(ctx context.Context, ts []dm.Target, sampled bool, now int64) {
	names := make([]string, len(ts))
	for i, t := range ts {
		names[i] = t.Name
	}
	res, err := m.Collector.Collect(ctx, api.StateCollectParams{Services: names, Sample: sampled})
	if err != nil {
		slog.Default().Warn("monitor collect", "err", err)
		return
	}
	byName := map[string]api.Collected{}
	for _, it := range res.Items {
		byName[it.Service] = it
	}
	for _, t := range ts {
		it, ok := byName[t.Name]
		if !ok || it.Error.Key != "" {
			if ok {
				slog.Default().Warn("monitor collect", "service", t.Name, "err", it.Error)
			}
			continue
		}
		rd := reading(it, now)
		m.mu.Lock()
		prev, had := m.prev[t.ServiceID]
		m.prev[t.ServiceID] = rd
		m.last[t.ServiceID] = now
		m.mu.Unlock()
		var pp *dm.Reading
		if had {
			pp = &prev
		}
		pts := rd.Points(t.Collect.Metrics, pp)
		rows := make([]port.MetricPoint, 0, len(pts))
		for _, p := range pts {
			rows = append(rows, port.MetricPoint{ServiceID: t.ServiceID, Metric: string(p.Metric), At: p.At, Value: p.Value})
		}
		before := now - int64(t.Collect.Retention)*86400*1000
		if err := m.Store.Write(ctx, func(tx Repo) error {
			if err := tx.PutPoints(rows); err != nil {
				return err
			}
			_, err := tx.PrunePoints(t.ServiceID, before)
			return err
		}); err != nil {
			slog.Default().Error("monitor collect: store", "service", t.Name, "err", err)
		}
	}
}

// dropOrphans drops, at most every orphanEvery, the points of services
// that no longer exist.
func (m *Module) dropOrphans(ctx context.Context, ids []string, now int64) {
	m.mu.Lock()
	if now-m.swept < orphanEvery.Milliseconds() {
		m.mu.Unlock()
		return
	}
	m.swept = now
	m.mu.Unlock()
	if err := m.Store.Write(ctx, func(tx Repo) error { _, err := tx.KeepPoints(ids); return err }); err != nil {
		slog.Default().Error("monitor collect: orphans", "err", err)
	}
}

// reading is a collected item as the domain reads it.
func reading(it api.Collected, now int64) dm.Reading {
	r := dm.Reading{At: now, Present: it.Present, Restarts: it.Restarts, Running: it.Running, Desired: it.Desired}
	if s := it.Sample; s != nil {
		r.Usage = &dm.Usage{CPUNanos: s.CPUNanos, CPURate: s.CPURate, MemBytes: s.MemBytes, Pids: s.Pids,
			IORead: s.IORead, IOWrite: s.IOWrite, NetRx: s.NetRx, NetTx: s.NetTx}
	}
	return r
}

// recordID is the stable identity points are kept under.
func recordID(r service.Record) string {
	if r.ID != "" {
		return r.ID
	}
	return r.Name()
}
