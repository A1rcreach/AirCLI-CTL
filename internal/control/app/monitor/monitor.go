// Package monitor is the control plane's side of the root watch: it keeps
// the findings of the host agent's scans. The host agent (app/monitor) scans,
// lists the items and runs health checks — machine facts — and reports
// each scan's findings as an monitor.scanned event; this module, as the feed
// handler of that event, deduplicates them into ctl.db (monitor_findings),
// resolves what two complete full scans no longer saw, notifies admins of
// fresh warnings (and reminds after repeat_after_hours), and answers
// monitor.findings.
package monitor

import (
	"context"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/monitor"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Repo is what the module persists: the findings.
type Repo = port.MonitorRepo

// Notifier stores, reminds and resolves notifications for findings.
type Notifier = module.FindingNotifier

// Events publishes business events (control/app/events).
type Events = module.EventPublisher

// SettingReader reads system monitor.* settings.
type SettingReader interface {
	Int(ctx context.Context, key ds.Key) (int64, error)
	Bool(ctx context.Context, key ds.Key) (bool, error)
}

// Module is the monitor findings module.
type Module struct {
	Store    port.UnitOfWork[Repo]
	Notifier Notifier
	Events   Events
	Values   SettingReader
}

// Name names the module.
func (m *Module) Name() string { return "monitor" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpMonitorFindings, Class: policy.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.findings},
	}
}

func (m *Module) global(ctx context.Context) dm.Global {
	g := dm.Defaults()
	if m.Values == nil {
		return g
	}
	if v, err := m.Values.Bool(ctx, Enabled); err == nil {
		g.Enabled = v
	}
	if v, err := m.Values.Int(ctx, ResolveAfterComplete); err == nil && v > 0 {
		g.ResolveAfterComplete = int(v)
	}
	if v, err := m.Values.Int(ctx, ResolvedRetainDays); err == nil && v > 0 {
		g.ResolvedRetainDays = int(v)
	}
	if v, err := m.Values.Int(ctx, RepeatAfterHours); err == nil && v >= 0 {
		g.RepeatAfterHours = int(v)
	}
	return g
}

func findingDraft(f api.FsFinding) dn.Draft {
	topic := api.TopicMonitorFinding + f.Kind
	return dn.Draft{Topic: topic, Severity: dn.Warn, Subject: f.Subject,
		Title: dn.T(api.NotifyTitle(topic), "subject", f.Subject), Body: dn.T(api.NotifyBody("monitor.finding"), "detail", clip(f.Detail, dn.MaxArg)),
		Audience: dn.Audience{Kind: dn.Admins}, DedupeKey: "monitor:" + f.Key}
}

// Ingest records one scan report (the feed handler of monitor.scanned). It is
// idempotent under the event key: fresh warnings are notified first, each
// keyed by the event and the finding, so a replay notifies nothing twice;
// open warnings past repeat_after_hours are reminded the same way; then the
// findings are written with the scan's own time. ctl.monitor:before and
// ctl.monitor:after are the crash points between.
func (m *Module) Ingest(ctx context.Context, s api.FsScanned, key string) error {
	g := m.global(ctx)
	var open []port.Finding
	err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		open, err = tx.ListFindings(true)
		return err
	})
	if err != nil {
		return err
	}
	openBy := map[string]port.Finding{}
	for _, f := range open {
		openBy[f.Key] = f
	}
	repeatMs := int64(g.RepeatAfterHours) * 3600 * 1000
	var fresh, remind []api.FsFinding
	if g.Enabled {
		for _, f := range s.Findings {
			if f.Severity != string(dn.Warn) {
				continue
			}
			prev, known := openBy[f.Key]
			if !known {
				fresh = append(fresh, f)
				continue
			}
			if g.RepeatAfterHours > 0 && (prev.LastNotified == 0 || s.StartedAt-prev.LastNotified >= repeatMs) {
				remind = append(remind, f)
			}
		}
	}
	for _, f := range fresh {
		if err := m.Notifier.Notify(ctx, findingDraft(f), key+":"+f.Key); err != nil {
			return err
		}
	}
	for _, f := range remind {
		if err := m.Notifier.Remind(ctx, findingDraft(f), key+":remind:"+f.Key); err != nil {
			return err
		}
	}
	module.Crashpoint("ctl.monitor:before")
	var added []api.FsFinding
	var resolved []string
	err = m.Store.Write(ctx, func(tx Repo) error {
		added = added[:0]
		notified := make([]string, 0, len(fresh)+len(remind))
		for _, f := range s.Findings {
			isNew, err := tx.PutFinding(port.Finding{Key: f.Key, Kind: f.Kind, Subject: f.Subject, Detail: f.Detail,
				Severity: f.Severity, Declared: f.Declared}, s.StartedAt)
			if err != nil {
				return err
			}
			if isNew && f.Severity == string(dn.Warn) {
				added = append(added, f)
			}
		}
		for _, f := range fresh {
			notified = append(notified, f.Key)
		}
		for _, f := range remind {
			notified = append(notified, f.Key)
		}
		if err := tx.MarkNotified(notified, s.StartedAt); err != nil {
			return err
		}
		if s.ResolveBefore > 0 {
			var err error
			resolved, err = tx.ResolveFindings(s.ResolveBefore, s.StartedAt)
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, f := range added {
		m.Events.Publish(ctx, api.EventMonitorFinding, f.Subject, f.Kind)
	}
	for _, k := range resolved {
		_ = m.Notifier.Resolve(ctx, "monitor:"+k)
	}
	module.Crashpoint("ctl.monitor:after")
	return nil
}

// Prune drops resolved findings past resolved_retain_days.
func (m *Module) Prune(ctx context.Context) error {
	g := m.global(ctx)
	before := int64(0)
	// Caller supplies "now" via a scan clock elsewhere; use retain window from
	// the newest resolved_at we would keep. Prefer Values-backed days.
	days := g.ResolvedRetainDays
	if days < 1 {
		days = 30
	}
	// Without an injected clock, prune relative to unix ms "now" from host
	// is not available here; use wall clock milliseconds.
	before = wallMilli() - int64(days)*86400*1000
	return m.Store.Write(ctx, func(tx Repo) error {
		_, err := tx.PruneResolved(before)
		return err
	})
}

func wallMilli() int64 {
	return time.Now().UnixMilli()
}

func (m *Module) findings(c *module.Call) (any, error) {
	p := c.Params.(*api.MonitorFindingsParams)
	res := api.MonitorFindingsResult{Findings: []api.MonitorFinding{}}
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		fs, err := tx.ListFindings(p.Open)
		for _, f := range fs {
			res.Findings = append(res.Findings, api.MonitorFinding{ID: f.ID, Kind: f.Kind, Subject: f.Subject, Detail: f.Detail,
				Severity: f.Severity, Declared: f.Declared, FirstSeen: f.FirstSeen, LastSeen: f.LastSeen, ResolvedAt: f.ResolvedAt})
		}
		return err
	})
	return res, err
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
