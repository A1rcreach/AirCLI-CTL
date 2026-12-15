// Package monitor is the control plane's side of the root watch: it keeps
// the findings of the host agent's scans. The host agent (app/monitor) scans,
// lists the items and runs health checks — machine facts — and reports
// each scan's findings as an monitor.scanned event; this module, as the feed
// handler of that event, deduplicates them into ctl.db (monitor_findings),
// resolves what two complete full scans no longer saw, notifies admins of
// fresh warnings and answers monitor.findings.
package monitor

import (
	"context"
	"encoding/json"
	"log/slog"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Repo is what the module persists: the findings.
type Repo = port.MonitorRepo

// Notifier stores a notification once per event key (control/app/notify).
type Notifier interface {
	Notify(ctx context.Context, d dn.Draft, eventKey string) error
}

// Events publishes business events (control/app/events).
type Events interface {
	Publish(ctx context.Context, kind, subject, data string)
}

// Module is the monitor findings module.
type Module struct {
	Store    port.UnitOfWork[Repo]
	Notifier Notifier
	Events   Events
	Log      *slog.Logger
}

// Name names the module.
func (m *Module) Name() string { return "monitor" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpMonitorFindings, Class: policy.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.findings},
	}
}

func (m *Module) log() *slog.Logger {
	if m.Log == nil {
		return slog.Default()
	}
	return m.Log
}

// Ingest records one scan report (the feed handler of monitor.scanned). It is
// idempotent under the event key: fresh warnings are notified first, each
// keyed by the event and the finding, so a replay notifies nothing twice;
// then the findings are written with the scan's own time, so a replay
// writes the same values. ctl.monitor:before and ctl.monitor:after are the
// crash points between.
func (m *Module) Ingest(ctx context.Context, e api.Event, key string) error {
	var s api.FsScanned
	if err := json.Unmarshal([]byte(e.Data), &s); err != nil {
		// a malformed report is skipped, not retried forever
		m.log().Error("scan report unreadable", "seq", e.Seq, "err", err)
		return nil
	}
	var fresh []api.FsFinding
	err := m.Store.Read(ctx, func(tx Repo) error {
		open, err := tx.OpenFindingKeys()
		for _, f := range s.Findings {
			if f.Severity == string(dn.Warn) && !open[f.Key] {
				fresh = append(fresh, f)
			}
		}
		return err
	})
	if err != nil {
		return err
	}
	for _, f := range fresh {
		topic := api.TopicMonitorFinding + f.Kind
		d := dn.Draft{Topic: topic, Severity: dn.Warn, Subject: f.Subject,
			Title: dn.T(api.NotifyTitle(topic), "subject", f.Subject), Body: dn.T(api.NotifyBody("monitor.finding"), "detail", clip(f.Detail, dn.MaxArg)),
			Audience: dn.Audience{Kind: dn.Admins}, DedupeKey: "monitor:" + f.Key}
		if err := m.Notifier.Notify(ctx, d, key+":"+f.Key); err != nil {
			return err
		}
	}
	module.Crashpoint("ctl.monitor:before")
	var added []api.FsFinding
	err = m.Store.Write(ctx, func(tx Repo) error {
		added = added[:0]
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
		if s.ResolveBefore > 0 {
			_, err := tx.ResolveFindings(s.ResolveBefore, s.StartedAt)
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
	module.Crashpoint("ctl.monitor:after")
	return nil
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
