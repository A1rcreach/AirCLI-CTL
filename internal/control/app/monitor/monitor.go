// Package monitor is the control plane's monitoring. It has two jobs:
//
//   - findings: the host agent delivers its scans' findings as
//     monitor.scanned_chunk pages plus a monitor.scanned summary; this
//     module assembles them into ctl.db, applies
//     resolve_after_complete_scans from its own complete-scan history,
//     notifies admins of fresh warnings (and reminds after
//     repeat_after_hours), and answers findings queries.
//   - time series, in three layers (control/domain/monitor): collection
//     is the host agent's (state.collect, through each runtime's adapter);
//     orchestration here (Run: the services' configured intervals,
//     metrics and retention under the settings' limits); query here too
//     (Query: the one read of the stored series, behind
//     service.monitor.query and the alert evaluation alike).
package monitor

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/monitor"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
)

type Repo = port.MonitorRepo
type Notifier = module.Notifier
type Events = module.EventPublisher

type SettingReader interface {
	Int(ctx context.Context, key ds.Key) (int64, error)
	Bool(ctx context.Context, key ds.Key) (bool, error)
}

type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Outbox   *outbox.Relay
	Notifier Notifier
	Events   Events
	Values   SettingReader
	// Services and Collector feed the time series (nil: none is kept).
	Services  Services
	Collector Collector

	mu     sync.Mutex
	last   map[string]int64      // service ID → its last collection (unix ms)
	prev   map[string]dm.Reading // service ID → its last reading (CPU rate)
	firing map[string]firing     // alert key → the rule firing now
	swept  int64                 // the last drop of deleted services' points
}

// recordT is a service record (the time series' targets).
type recordT = service.Record

// New is a module with its in-memory orchestration state.
func New(m *Module) *Module {
	m.last, m.prev, m.firing = map[string]int64{}, map[string]dm.Reading{}, map[string]firing{}
	return m
}

func (m *Module) Name() string { return "monitor" }

func (m *Module) Ops() []module.OpDef {
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpServiceMonitorFindings, Meta: auth, Effect: module.Read, Resource: module.SystemResource}, m.findings),
		module.Typed(module.OpDef{Op: api.OpServiceMonitorQuery, Meta: auth, Effect: module.Read, Resource: module.SystemResource}, m.query),
		module.Typed(module.OpDef{Op: api.OpServiceMonitorCatalog, Meta: auth, Effect: module.Read, Resource: module.SystemResource}, m.catalog),
		module.Typed(module.OpDef{Op: api.OpServiceMonitorAlerts, Meta: auth, Effect: module.Read, Resource: module.SystemResource}, m.alerts),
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

// IngestChunk stores one findings page and, when the report is complete, Accepts it.
func (m *Module) IngestChunk(ctx context.Context, c api.FsScanChunk, key string) error {
	b, err := json.Marshal(c.Findings)
	if err != nil {
		return err
	}
	var sum port.ScanSummary
	var findingsJSON []byte
	var ready bool
	err = m.Store.Write(ctx, func(tx Repo) error {
		if err := tx.PutScanChunk(port.ScanChunk{ScanID: c.ScanID, Index: c.Index, Total: c.Total, Findings: b}); err != nil {
			return err
		}
		var err error
		sum, findingsJSON, ready, err = tx.TakeScanReport(c.ScanID)
		return err
	})
	if err != nil || !ready {
		return err
	}
	return m.acceptJSON(ctx, sum, findingsJSON, key)
}

// IngestSummary stores the scan summary and, when chunks are ready, Accepts.
func (m *Module) IngestSummary(ctx context.Context, s api.FsScanned, key string) error {
	var sum port.ScanSummary
	var findingsJSON []byte
	var ready bool
	err := m.Store.Write(ctx, func(tx Repo) error {
		ok, err := tx.PutScanSummary(port.ScanSummary{
			ScanID: s.ScanID, Mode: s.Mode, Complete: s.Complete, StartedAt: s.StartedAt,
			FindingCount: s.FindingCount, Chunks: s.Chunks,
		})
		if err != nil || !ok {
			return err
		}
		sum, findingsJSON, ready, err = tx.TakeScanReport(s.ScanID)
		return err
	})
	if err != nil || !ready {
		return err
	}
	return m.acceptJSON(ctx, sum, findingsJSON, key)
}

// Ingest is an alias of IngestSummary for feed wiring.
func (m *Module) Ingest(ctx context.Context, s api.FsScanned, key string) error {
	return m.IngestSummary(ctx, s, key)
}

func (m *Module) acceptJSON(ctx context.Context, sum port.ScanSummary, findingsJSON []byte, key string) error {
	var findings []api.FsFinding
	if len(findingsJSON) > 0 && string(findingsJSON) != "null" {
		if err := jsonstrict.Decode(findingsJSON, &findings); err != nil {
			return err
		}
	}
	return m.Accept(ctx, sum, findings, key)
}

// Accept notifies, writes findings, and resolves using resolve_after_complete_scans.
func (m *Module) Accept(ctx context.Context, sum port.ScanSummary, findings []api.FsFinding, key string) error {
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
		for _, f := range findings {
			if f.Severity != string(dn.Warn) {
				continue
			}
			prev, known := openBy[f.Key]
			if !known {
				fresh = append(fresh, f)
				continue
			}
			if g.RepeatAfterHours > 0 && (prev.LastNotified == 0 || sum.StartedAt-prev.LastNotified >= repeatMs) {
				remind = append(remind, f)
			}
		}
	}
	for _, f := range fresh {
		if err := m.Notifier.Emit(ctx, dn.SignalFromDraft(findingDraft(f), key+":"+f.Key)); err != nil {
			return err
		}
	}
	for _, f := range remind {
		sig := dn.SignalFromDraft(findingDraft(f), key+":remind:"+f.Key)
		sig.Remind = true
		if err := m.Notifier.Emit(ctx, sig); err != nil {
			return err
		}
	}
	module.Crashpoint("ctl.monitor:before")
	var added []api.FsFinding
	var resolved []string
	err = m.Store.Write(ctx, func(tx Repo) error {
		added = added[:0]
		notified := make([]string, 0, len(fresh)+len(remind))
		for _, f := range findings {
			isNew, err := tx.PutFinding(port.Finding{Key: f.Key, Kind: f.Kind, Subject: f.Subject, Detail: f.Detail,
				Severity: f.Severity, Declared: f.Declared}, sum.StartedAt)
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
		if err := tx.MarkNotified(notified, sum.StartedAt); err != nil {
			return err
		}
		if sum.Mode == "full" && sum.Complete {
			if err := tx.RecordCompleteScan(sum.StartedAt); err != nil {
				return err
			}
			n := g.ResolveAfterComplete
			if n < 1 {
				n = 2
			}
			if cutoff, ok, err := tx.CompleteScanCutoff(n); err != nil {
				return err
			} else if ok {
				resolved, err = tx.ResolveFindings(cutoff, sum.StartedAt)
				return err
			}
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
		_ = m.Notifier.Emit(ctx, dn.ResolveSignal("monitor:"+k))
	}
	module.Crashpoint("ctl.monitor:after")
	return nil
}

func (m *Module) Prune(ctx context.Context) error {
	g := m.global(ctx)
	days := g.ResolvedRetainDays
	if days < 1 {
		days = 30
	}
	before := m.Env.Now().UnixMilli() - int64(days)*86400*1000
	return m.Store.Write(ctx, func(tx Repo) error {
		_, err := tx.PruneResolved(before)
		return err
	})
}

func (m *Module) findings(c module.TypedCall[api.MonitorFindingsParams]) (any, error) {
	p := c.Params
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
