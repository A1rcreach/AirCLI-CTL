package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/monitor"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
)

// TopicAlertSignal is the control-plane outbox topic for monitor alert signals.
const TopicAlertSignal = "monitor.alert.signal"

// firing is a rule that fires now.
type firing struct {
	service string
	rule    dm.Alert
	verdict dm.Verdict
}

// RegisterOutbox binds durable monitor alert signal delivery to relay r.
func (m *Module) RegisterOutbox(r *outbox.Relay) {
	r.Register(TopicAlertSignal, func(ctx context.Context, rec outbox.Record) error {
		var sig dn.AlertSignal
		if err := jsonstrict.Decode([]byte(rec.Payload), &sig); err != nil {
			return outbox.Permanent(err)
		}
		if m.Notifier == nil {
			return outbox.Permanent(errors.New("monitor alert notifier not configured"))
		}
		return m.Notifier.Emit(ctx, sig)
	})
}

type evaluatedRule struct {
	key     string
	rule    dm.Alert
	verdict dm.Verdict
}

// evaluate judges the rules of the services just collected on their
// stored series (the query layer): alert state changes and outbox signal
// records commit atomically in one SQLite transaction; in-memory cache is
// updated only after commit succeeds, and the outbox relay handles idempotent
// delivery with backoff retries.
func (m *Module) evaluate(ctx context.Context, ts []dm.Target, now int64) {
	nowSec := now / 1000
	if nowSec <= 0 && m.Env.Clock != nil {
		nowSec = m.Env.Now().Unix()
	}
	for _, t := range ts {
		seen := map[string]bool{}
		var evals []evaluatedRule
		for _, a := range t.Alerts {
			key := a.Key(t.ServiceID)
			seen[key] = true
			ss, err := m.Query(ctx, t.ServiceID, dm.Query{Metrics: []dm.Metric{a.Metric}, Since: now - a.Window(t.Collect.Interval), Until: now, Agg: dm.AggAvg})
			if err != nil || len(ss) != 1 {
				slog.Default().Warn("monitor alert: query", "service", t.Name, "err", err)
				continue
			}
			evals = append(evals, evaluatedRule{
				key:     key,
				rule:    a,
				verdict: dm.Assess(a, ss[0].Points, now),
			})
		}

		var enqueued bool
		var nextFiring map[string]firing
		err := m.Store.Write(ctx, func(tx Repo) error {
			existing, err := tx.ListFiringAlerts()
			if err != nil {
				return err
			}
			prevByKey := make(map[string]port.FiringAlert, len(existing))
			for _, fa := range existing {
				prevByKey[fa.AlertKey] = fa
			}

			for _, ev := range evals {
				prev, was := prevByKey[ev.key]
				if ev.verdict.Firing {
					ruleJSON, err := json.Marshal(ev.rule)
					if err != nil {
						return err
					}
					if err := tx.PutFiringAlert(port.FiringAlert{
						AlertKey:    ev.key,
						ServiceID:   t.ServiceID,
						ServiceName: t.Name,
						RuleJSON:    string(ruleJSON),
						Measure:     ev.verdict.Value,
						Since:       ev.verdict.Since,
						UpdatedAt:   now,
					}); err != nil {
						return err
					}
					if !was {
						sig := dn.SignalFromDraft(alertDraft(t.Name, ev.key, ev.rule, ev.verdict), "monitor:alert:"+ev.key+":"+strconv.FormatInt(ev.verdict.Since, 10))
						raw, err := json.Marshal(sig)
						if err != nil {
							return err
						}
						dedupe := "monitor:alert:fire:" + ev.key + ":" + strconv.FormatInt(ev.verdict.Since, 10)
						if err := tx.EnqueueOutbox(outbox.NewRecord(m.newOutboxID(dedupe), TopicAlertSignal, dedupe, string(raw), nowSec)); err != nil {
							return err
						}
						enqueued = true
					}
				} else if was {
					if err := tx.DeleteFiringAlert(ev.key); err != nil {
						return err
					}
					sig := dn.ResolveSignal(alertDedupe(ev.key))
					raw, err := json.Marshal(sig)
					if err != nil {
						return err
					}
					dedupe := "monitor:alert:resolve:" + ev.key + ":" + strconv.FormatInt(prev.Since, 10)
					if err := tx.EnqueueOutbox(outbox.NewRecord(m.newOutboxID(dedupe), TopicAlertSignal, dedupe, string(raw), nowSec)); err != nil {
						return err
					}
					enqueued = true
				}
			}

			for key, prev := range prevByKey {
				if prev.ServiceID == t.ServiceID && !seen[key] {
					if err := tx.DeleteFiringAlert(key); err != nil {
						return err
					}
					sig := dn.ResolveSignal(alertDedupe(key))
					raw, err := json.Marshal(sig)
					if err != nil {
						return err
					}
					dedupe := "monitor:alert:gone:" + key + ":" + strconv.FormatInt(prev.Since, 10)
					if err := tx.EnqueueOutbox(outbox.NewRecord(m.newOutboxID(dedupe), TopicAlertSignal, dedupe, string(raw), nowSec)); err != nil {
						return err
					}
					enqueued = true
				}
			}

			// Snapshot committed firing alerts for in-memory mirror update after tx commits.
			updated, err := tx.ListFiringAlerts()
			if err != nil {
				return err
			}
			nextFiring = make(map[string]firing, len(updated))
			for _, fa := range updated {
				var rule dm.Alert
				_ = json.Unmarshal([]byte(fa.RuleJSON), &rule)
				nextFiring[fa.AlertKey] = firing{
					service: fa.ServiceName,
					rule:    rule,
					verdict: dm.Verdict{Firing: true, Value: fa.Measure, Since: fa.Since},
				}
			}
			return nil
		})
		if err != nil {
			slog.Default().Warn("monitor alert: persist transition", "service", t.Name, "err", err)
			continue
		}

		// Update in-memory cache ONLY after SQLite transaction committed.
		m.mu.Lock()
		m.firing = nextFiring
		m.mu.Unlock()
		if enqueued && m.Outbox != nil {
			m.Outbox.Wake()
		}
	}
}

func (m *Module) newOutboxID(fallback string) string {
	if m.Env.IDs != nil {
		return m.Env.IDs.New()
	}
	return fallback
}

func alertDedupe(key string) string { return "monitor:alert:" + key }

func alertDraft(service, key string, a dm.Alert, v dm.Verdict) dn.Draft {
	detail := a.String() + " (now " + strconv.FormatFloat(v.Value, 'g', 6, 64) + ")"
	return dn.Draft{Topic: api.TopicMonitorAlert, Severity: dn.Warn, Subject: service,
		Title:    dn.T(api.NotifyTitle(api.TopicMonitorAlert), "subject", service),
		Body:     dn.T(api.NotifyBody(api.TopicMonitorAlert), "detail", clip(detail, dn.MaxArg)),
		Audience: dn.Audience{Kind: dn.Admins}, DedupeKey: alertDedupe(key)}
}

// alerts lists the rules firing now (service.monitor.alerts) from durable storage.
func (m *Module) alerts(c module.TypedCall[api.Empty]) (any, error) {
	if m.Store != nil {
		var rows []port.FiringAlert
		if err := m.Store.Read(c.Ctx, func(tx Repo) error {
			var err error
			rows, err = tx.ListFiringAlerts()
			return err
		}); err != nil {
			return nil, err
		}
		out := make([]api.MonitorAlert, 0, len(rows))
		for _, fa := range rows {
			var rule dm.Alert
			_ = json.Unmarshal([]byte(fa.RuleJSON), &rule)
			out = append(out, api.MonitorAlert{
				Service: fa.ServiceName,
				Measure: fa.Measure,
				Since:   fa.Since,
				Rule:    api.MonitorAlertRule{Metric: string(rule.Metric), Op: string(rule.Op), Threshold: rule.Threshold, ForSeconds: rule.For},
			})
		}
		slices.SortFunc(out, func(a, b api.MonitorAlert) int {
			if c := strings.Compare(a.Service, b.Service); c != 0 {
				return c
			}
			return strings.Compare(a.Rule.Metric, b.Rule.Metric)
		})
		return api.MonitorAlertsResult{Alerts: out}, nil
	}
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
