package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Scan modes.
const (
	ModeFull        = "full"
	ModeIncremental = "incremental"
)

func (m *Module) services(ctx context.Context) ([]machine.Service, error) {
	return m.Services.All(ctx)
}

// classified lists and classifies the root's items.
func (m *Module) classified(ctx context.Context, recs []machine.Service) ([]dm.Item, error) {
	raw, err := m.Scanner.Items(ctx, m.Env.Layout.Root, slices.Sorted(maps.Keys(machine.ServiceKinds)))
	if err != nil {
		return nil, err
	}
	extra, err := m.loadRoots(ctx)
	if err != nil {
		return nil, err
	}
	for _, root := range extra {
		if root == m.Env.Layout.Root {
			continue
		}
		more, err := m.Scanner.Items(ctx, root, nil)
		if err != nil {
			return nil, err
		}
		raw = append(raw, more...)
	}
	return dm.Classify(items(raw), recs, m.Env.Layout.Root), nil
}

// Incremental relists the items (cheap: two directory levels) and
// records unregistered ones; it never resolves anything.
func (m *Module) Incremental(ctx context.Context) (api.MonitorScanInfo, error) {
	m.scanMu.Lock()
	defer m.scanMu.Unlock()
	info := api.MonitorScanInfo{Mode: ModeIncremental, StartedAt: m.stamp(), Complete: true}
	info = m.withLimits(info)
	recs, err := m.services(ctx)
	if err != nil {
		return info, err
	}
	items, err := m.classified(ctx, recs)
	if err != nil {
		return m.failed(ctx, info, err)
	}
	info.Entries = len(items)
	return m.persist(ctx, info, items, dm.ExternalFindings(items))
}

// Full scans everything: items, a bounded deep walk of every item,
// external dependencies of processes, containers and specs, units
// pointing into the root, stray listeners and declared paths. Findings
// absent from two consecutive complete full scans are resolved.
func (m *Module) Full(ctx context.Context) (api.MonitorScanInfo, error) {
	m.scanMu.Lock()
	defer m.scanMu.Unlock()
	info := api.MonitorScanInfo{Mode: ModeFull, StartedAt: m.stamp(), Complete: true}
	info = m.withLimits(info)
	recs, err := m.services(ctx)
	if err != nil {
		return info, err
	}
	items, err := m.classified(ctx, recs)
	if err != nil {
		return m.failed(ctx, info, err)
	}
	fs := dm.ExternalFindings(items)
	lim := m.limits()
	for _, it := range items {
		if !it.IsDir || (it.Category != dm.Service && it.Category != dm.External) {
			continue
		}
		left := lim
		left.MaxEntries = lim.MaxEntries - info.Entries
		if left.MaxEntries <= 0 {
			info.Complete = false
			break
		}
		complete, err := m.Scanner.Walk(ctx, it.Path, left, nil, func(e spi.Entry) error {
			info.Entries++
			fs = append(fs, dm.EntryFindings(it, entry(e))...)
			return nil
		})
		if err != nil {
			if ctx.Err() != nil {
				return info, ctx.Err()
			}
			m.log().Warn("monitor: walk", "item", it.Path, "err", err)
			info.Complete = false
			continue
		}
		info.Complete = info.Complete && complete
	}
	deps, strays := m.observe(ctx, items, recs)
	fs = append(fs, dm.DepFindings(deps)...)
	fs = append(fs, dm.ListenerFindings(strays, recs, m.Env.Layout.Root)...)
	fs = append(fs, dm.UnitFindings(m.unitRefs(ctx), recs, m.Env.Layout.Root)...)
	for _, r := range recs {
		fs = append(fs, dm.PathFindings(r.Name, m.pathStates(r.Monitor.Paths), -1, -1)...)
	}
	return m.persist(ctx, info, items, fs)
}

func (m *Module) pathStates(ps []string) []dm.PathState {
	var out []dm.PathState
	for _, p := range ps {
		e, err := m.Scanner.Lstat(p)
		out = append(out, dm.PathState{Path: p, Exists: err == nil, UID: e.UID, GID: e.GID})
	}
	return out
}

func (m *Module) unitRefs(ctx context.Context) []dm.UnitRef {
	if m.Units == nil {
		return nil
	}
	list, err := m.Units.List(ctx, "*.service")
	if err != nil {
		m.log().Warn("monitor: list units", "err", err)
		return nil
	}
	var out []dm.UnitRef
	for _, u := range list {
		st, err := m.Units.Status(ctx, u.Name)
		if err != nil {
			continue
		}
		out = append(out, dm.UnitRef{Name: u.Name, FragmentPath: st.FragmentPath, WorkingDir: st.WorkingDir, ExecStart: st.ExecStart})
	}
	return out
}

// owner finds the item a path belongs to.
func owner(items []dm.Item, p string) (dm.Item, bool) {
	for _, it := range items {
		if it.Kind != "" && validate.Within(it.Path, p) {
			return it, true
		}
	}
	return dm.Item{}, false
}

// observeRef observes a service's object in its runtime.
func (m *Module) observeRef(ctx context.Context, r machine.Ref) (spi.Observation, error) {
	if m.Observers == nil {
		return spi.Observation{}, fault.New(fault.Unsupported, "no runtime observers")
	}
	o, err := m.Observers.Observer(spi.RuntimeKind(r.Kind))
	if err != nil {
		return spi.Observation{}, err
	}
	return o.Observe(ctx, module.BackendRef(r))
}

// observe gathers external dependencies (processes, container mounts, specs)
// and listening processes running from below the root.
func (m *Module) observe(ctx context.Context, items []dm.Item, recs []machine.Service) ([]dm.ExternalDep, []dm.StrayListener) {
	root := m.Env.Layout.Root
	itemOf := map[string]dm.Item{} // service name → its item
	unitOf := map[string]string{}  // unit → service
	specOf := map[string]*machine.Service{}
	for i := range recs {
		r := &recs[i]
		specOf[r.Name] = r
		if u := r.Ref.Unit(); u != "" {
			unitOf[u] = r.Name
		}
		dir := r.Dir(root)
		it := dm.Item{Path: dir, Kind: r.Kind, Name: r.Name, Category: dm.Service, Service: r.Name}
		itemOf[r.Name] = it
	}
	observed := map[string][]dm.ObservedPath{} // item path → paths
	itemByPath := map[string]dm.Item{}
	addObs := func(it dm.Item, o ...dm.ObservedPath) {
		itemByPath[it.Path] = it
		observed[it.Path] = append(observed[it.Path], o...)
	}
	where := map[uint32]string{} // pid → a path of it below the root
	var strays []dm.StrayListener
	if m.Procs != nil {
		procs, err := m.Procs.All()
		if err != nil {
			m.log().Warn("monitor: processes", "err", err)
		}
		for _, p := range procs {
			raw, err := m.Procs.Paths(p.PID)
			if err != nil {
				continue
			}
			paths := procPaths(raw)
			var it dm.Item
			found := false
			if svc, ok := unitOf[p.Unit]; ok {
				it, found = itemOf[svc], true
			}
			for _, o := range paths {
				if (o.Source == dm.FromExe || o.Source == dm.FromCwd) && validate.Within(root, o.Path) {
					where[p.PID] = o.Path
					if !found {
						it, found = owner(items, o.Path)
						if found && it.Service != "" {
							it = itemOf[it.Service]
						}
					}
				}
			}
			if found {
				addObs(it, paths...)
			}
		}
		if ls, err := m.Procs.Listeners(); err == nil {
			for _, l := range ls {
				if p, ok := where[l.PID]; ok && l.PID != 0 {
					if _, claimed := unitOf[l.Unit]; !claimed {
						strays = append(strays, dm.StrayListener{Port: l.Port, Path: p})
					}
				}
			}
		}
	}
	for _, r := range recs {
		it := itemOf[r.Name]
		if r.Program != "" {
			addObs(it, dm.ObservedPath{Path: r.Program, Source: dm.FromSpec, Detail: "program"})
		}
		if r.Ref.Docker == nil {
			continue
		}
		ob, err := m.observeRef(ctx, r.Ref)
		if err != nil || ob.Native.Docker == nil {
			continue
		}
		for _, mt := range ob.Native.Docker.Mounts {
			if mt.Type == "bind" || mt.Type == "volume" {
				addObs(it, dm.ObservedPath{Path: mt.Source, Source: dm.FromContainer, Detail: "container " + r.Ref.Docker.Name})
			}
		}
	}
	var deps []dm.ExternalDep
	for p, obs := range observed {
		it := itemByPath[p]
		deps = append(deps, dm.ExternalDeps(it, obs, specOf[it.Service], root)...)
	}
	return deps, strays
}

func (m *Module) failed(ctx context.Context, info api.MonitorScanInfo, cause error) (api.MonitorScanInfo, error) {
	info.Complete, info.Error = false, cause.Error()
	info.FinishedAt = m.stamp()
	_ = m.Store.Write(ctx, func(tx Repo) error { _, err := tx.AddScan(scanRow(info)); return err })
	return info, cause
}

func scanRow(i api.MonitorScanInfo) port.MonitorScan {
	return port.MonitorScan{Mode: i.Mode, StartedAt: i.StartedAt, Finished: i.FinishedAt, Complete: i.Complete,
		Entries: i.Entries, Findings: i.Findings, Error: i.Error}
}

// maxChunkBytes keeps each scanned_chunk event well under api.MaxFrame.
const maxChunkBytes = 1 << 20

// persist records the items and the scan in one write, then delivers findings
// as monitor.scanned_chunk pages plus a monitor.scanned summary (no findings
// in the summary). Control assembles chunks and applies resolve_after from
// its own complete-scan history. A lost delivery is repeated by the next scan.
func (m *Module) persist(ctx context.Context, info api.MonitorScanInfo, items []dm.Item, fs []dm.Finding) (api.MonitorScanInfo, error) {
	fs = dm.Dedupe(fs)
	info.Findings = len(fs)
	findings := make([]api.FsFinding, 0, len(fs))
	for _, f := range fs {
		findings = append(findings, api.FsFinding{Key: f.Key, Kind: string(f.Kind), Subject: f.Subject, Detail: f.Detail,
			Severity: f.Severity, Declared: f.Declared})
	}
	err := m.Store.Write(ctx, func(tx Repo) error {
		if err := tx.PutItems(items, info.StartedAt, true); err != nil {
			return err
		}
		info.FinishedAt = m.stamp()
		_, err := tx.AddScan(scanRow(info))
		return err
	})
	if err != nil {
		return info, err
	}
	scanID := fmt.Sprintf("%d", info.StartedAt)
	chunks := splitFindings(findings, maxChunkBytes)
	for i, part := range chunks {
		payload, err := json.Marshal(api.FsScanChunk{ScanID: scanID, Index: i, Total: len(chunks), Findings: part})
		if err != nil {
			return info, err
		}
		m.Env.Events.Publish(ctx, api.EventMonitorScannedChunk, m.Env.Layout.Root, string(payload))
	}
	summary, err := json.Marshal(api.FsScanned{
		ScanID: scanID, Mode: info.Mode, Complete: info.Complete, StartedAt: info.StartedAt,
		FindingCount: len(findings), Chunks: len(chunks),
	})
	if err != nil {
		return info, err
	}
	m.Env.Events.Publish(ctx, api.EventMonitorScanned, m.Env.Layout.Root, string(summary))
	if info.Mode == ModeFull && !info.Complete {
		m.Env.Notify(ctx, api.NotifyDraft{Topic: api.TopicMonitorScanIncomplete, Severity: api.NotifyWarn, Subject: m.Env.Layout.Root,
			Title: api.T(api.NotifyTitle(api.TopicMonitorScanIncomplete)), Body: api.T(api.NotifyBody(api.TopicMonitorScanIncomplete), "entries", strconv.Itoa(info.Entries)),
			Audience: api.NotifyAudience{Kind: api.NotifyAdmins}, DedupeKey: api.TopicMonitorScanIncomplete})
	}
	return info, nil
}

func splitFindings(fs []api.FsFinding, maxBytes int) [][]api.FsFinding {
	if len(fs) == 0 {
		return nil
	}
	var out [][]api.FsFinding
	var cur []api.FsFinding
	size := 2 // []
	for _, f := range fs {
		b, _ := json.Marshal(f)
		need := len(b)
		if len(cur) > 0 {
			need++ // comma
		}
		if len(cur) > 0 && size+need > maxBytes {
			out = append(out, cur)
			cur = nil
			size = 2
			need = len(b)
		}
		cur = append(cur, f)
		size += need
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// overflow handles lost tree events: a full scan and a warning.
func (m *Module) overflow(ctx context.Context) {
	m.Env.Notify(ctx, api.NotifyDraft{Topic: api.TopicMonitorQueueOverflowed, Severity: api.NotifyWarn, Subject: m.Env.Layout.Root,
		Title: api.T(api.NotifyTitle(api.TopicMonitorQueueOverflowed)), Audience: api.NotifyAudience{Kind: api.NotifyAdmins}, DedupeKey: api.TopicMonitorQueueOverflowed})
	m.full(ctx)
}

// items, entry and procPaths read the scanner's and /proc's machine facts
// as the monitor's model.
func items(ts []spi.TreeItem) []dm.Item {
	out := make([]dm.Item, 0, len(ts))
	for _, t := range ts {
		out = append(out, dm.Item{Path: t.Path, Kind: t.Parent, Name: t.Name, UID: t.UID, GID: t.GID, Mode: t.Mode, IsDir: t.IsDir})
	}
	return out
}

func entry(e spi.Entry) dm.Entry {
	return dm.Entry{Path: e.Path, Type: dm.EntryType(e.Type), UID: e.UID, GID: e.GID, Mode: e.Mode, LinkTarget: e.LinkTarget}
}

func procPaths(ps []spi.ProcessPath) []dm.ObservedPath {
	out := make([]dm.ObservedPath, 0, len(ps))
	for _, p := range ps {
		out = append(out, dm.ObservedPath{Path: p.Path, Source: dm.DepSource(p.Source), Detail: p.Detail})
	}
	return out
}

func (m *Module) withLimits(info api.MonitorScanInfo) api.MonitorScanInfo {
	l := m.limits()
	info.MaxDepth = l.MaxDepth
	info.MaxEntries = l.MaxEntries
	info.BudgetMs = l.Budget.Milliseconds()
	return info
}
