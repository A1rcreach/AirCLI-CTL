package monitor

import (
	"context"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/monitor"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
)

// firing is a rule that fires now.
type firing struct {
	service string
	rule    dm.Alert
	verdict dm.Verdict
}

// evaluate judges the rules of the services just collected on their
// stored series (the query layer): a rule that starts firing notifies
// the admins once, one that stops (or is no longer configured) resolves
// its notification.
func (m *Module) evaluate(ctx context.Context, ts []dm.Target, now int64) {
	for _, t := range ts {
		seen := map[string]bool{}
		for _, a := range t.Alerts {
			key := a.Key(t.ServiceID)
			seen[key] = true
			ss, err := m.Query(ctx, t.ServiceID, dm.Query{Metrics: []dm.Metric{a.Metric}, Since: now - a.Window(t.Collect.Interval), Until: now, Agg: dm.AggAvg})
			if err != nil || len(ss) != 1 {
				slog.Default().Warn("monitor alert: query", "service", t.Name, "err", err)
				continue
			}
			v := dm.Assess(a, ss[0].Points, now)
			m.mu.Lock()
			_, was := m.firing[key]
			if v.Firing {
				m.firing[key] = firing{service: t.Name, rule: a, verdict: v}
			} else {
				delete(m.firing, key)
			}
			m.mu.Unlock()
			switch {
			case v.Firing && !was:
				if err := m.Notifier.Emit(ctx, dn.SignalFromDraft(alertDraft(t.Name, key, a, v), "monitor:alert:"+key+":"+strconv.FormatInt(v.Since, 10))); err != nil {
					slog.Default().Warn("monitor alert: notify", "service", t.Name, "err", err)
				}
			case !v.Firing && was:
				_ = m.Notifier.Emit(ctx, dn.ResolveSignal(alertDedupe(key)))
			}
		}
		m.mu.Lock()
		var gone []string
		for key := range m.firing {
			if strings.HasPrefix(key, t.ServiceID+":") && !seen[key] {
				gone = append(gone, key)
				delete(m.firing, key)
			}
		}
		m.mu.Unlock()
		for _, key := range gone {
			_ = m.Notifier.Emit(ctx, dn.ResolveSignal(alertDedupe(key)))
		}
	}
}

func alertDedupe(key string) string { return "monitor:alert:" + key }

func alertDraft(service, key string, a dm.Alert, v dm.Verdict) dn.Draft {
	detail := a.String() + " (now " + strconv.FormatFloat(v.Value, 'g', 6, 64) + ")"
	return dn.Draft{Topic: api.TopicMonitorAlert, Severity: dn.Warn, Subject: service,
		Title:    dn.T(api.NotifyTitle(api.TopicMonitorAlert), "subject", service),
		Body:     dn.T(api.NotifyBody(api.TopicMonitorAlert), "detail", clip(detail, dn.MaxArg)),
		Audience: dn.Audience{Kind: dn.Admins}, DedupeKey: alertDedupe(key)}
}

// alerts lists the rules firing now (service.monitor.alerts).
func (m *Module) alerts(module.TypedCall[api.Empty]) (any, error) {
	m.mu.Lock()
	out := make([]api.MonitorAlert, 0, len(m.firing))
	for _, f := range m.firing {
		out = append(out, api.MonitorAlert{Service: f.service, Measure: f.verdict.Value, Since: f.verdict.Since,
			Rule: api.MonitorAlertRule{Metric: string(f.rule.Metric), Op: string(f.rule.Op), Threshold: f.rule.Threshold, ForSeconds: f.rule.For}})
	}
	m.mu.Unlock()
	slices.SortFunc(out, func(a, b api.MonitorAlert) int {
		if c := strings.Compare(a.Service, b.Service); c != 0 {
			return c
		}
		return strings.Compare(a.Rule.Metric, b.Rule.Metric)
	})
	return api.MonitorAlertsResult{Alerts: out}, nil
}
