package monitor

import (
	"context"
	"fmt"
	"path"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Scan modes.
const (
	ModeFull        = "full"
	ModeIncremental = "incremental"
)

func (m *Module) services(ctx context.Context) ([]service.Record, error) {
	var recs []service.Record
	err := m.Store.Read(ctx, func(tx port.Tx) error {
		var err error
		recs, err = tx.ListServices()
		return err
	})
	return recs, err
}

// classified lists and classifies the root's items.
func (m *Module) classified(ctx context.Context, recs []service.Record) ([]dm.Item, error) {
	raw, err := m.Scanner.Items(ctx, m.Env.Layout.Root)
	if err != nil {
		return nil, err
	}
	return dm.Classify(raw, recs, m.Env.Layout.Root), nil
}

// Incremental relists the items (cheap: two directory levels) and
// records unregistered ones; it never resolves anything.
func (m *Module) Incremental(ctx context.Context) (api.MonitorScanInfo, error) {
	m.scanMu.Lock()
	defer m.scanMu.Unlock()
	info := api.MonitorScanInfo{Mode: ModeIncremental, StartedAt: m.stamp(), Complete: true}
	recs, err := m.services(ctx)
	if err != nil {
		return info, err
	}
	items, err := m.classified(ctx, recs)
	if err != nil {
		return m.failed(ctx, info, err)
	}
	info.Entries = len(items)
	return m.persist(ctx, info, items, dm.UnregisteredFindings(items))
}

// Full scans everything: items, a bounded deep walk of every item,
// external dependencies of processes, containers and specs, units
// pointing into the root, stray listeners and declared paths. Findings
// absent from two consecutive complete full scans are resolved.
func (m *Module) Full(ctx context.Context) (api.MonitorScanInfo, error) {
	m.scanMu.Lock()
	defer m.scanMu.Unlock()
	info := api.MonitorScanInfo{Mode: ModeFull, StartedAt: m.stamp(), Complete: true}
	recs, err := m.services(ctx)
	if err != nil {
		return info, err
	}
	items, err := m.classified(ctx, recs)
	if err != nil {
		return m.failed(ctx, info, err)
	}
	fs := dm.UnregisteredFindings(items)
	lim := m.limits()
	for _, it := range items {
		if !it.IsDir || (it.Category != dm.Registered && it.Category != dm.Unregistered) {
			continue
		}
		left := lim
		left.MaxEntries = lim.MaxEntries - info.Entries
		if left.MaxEntries <= 0 {
			info.Complete = false
			break
		}
		complete, err := m.Scanner.Walk(ctx, it.Path, left, nil, func(e dm.Entry) error {
			info.Entries++
			fs = append(fs, dm.EntryFindings(it, e)...)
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
		fs = append(fs, dm.PathFindings(r.Name(), m.pathStates(r.Spec.Monitor.Paths), 0, 0)...)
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
		if it.Kind != "" && dm.Under(p, it.Path) {
			return it, true
		}
	}
	return dm.Item{}, false
}

// observe gathers external dependencies (processes, containers, specs)
// and listening processes running from below the root.
func (m *Module) observe(ctx context.Context, items []dm.Item, recs []service.Record) ([]dm.ExternalDep, []dm.StrayListener) {
	root := m.Env.Layout.Root
	itemOf := map[string]dm.Item{} // service name → its item
	unitOf := map[string]string{}  // unit → service
	specOf := map[string]*service.Spec{}
	for i := range recs {
		r := &recs[i]
		specOf[r.Name()] = &r.Spec
		if u := r.UnitName(); u != "" {
			unitOf[u] = r.Name()
		}
		dir := service.TargetDir(root, r.Spec)
		it := dm.Item{Path: dir, Kind: r.Kind(), Name: r.Name(), Category: dm.Registered, Service: r.Name()}
		itemOf[r.Name()] = it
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
			paths, err := m.Procs.Paths(p.PID)
			if err != nil {
				continue
			}
			var it dm.Item
			found := false
			if svc, ok := unitOf[p.Unit]; ok {
				it, found = itemOf[svc], true
			}
			for _, o := range paths {
				if (o.Source == dm.FromExe || o.Source == dm.FromCwd) && dm.Under(o.Path, root) {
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
		it := itemOf[r.Name()]
		if a := r.Spec.Exec.Argv; len(a) > 0 && path.IsAbs(a[0]) {
			addObs(it, dm.ObservedPath{Path: a[0], Source: dm.FromSpec, Detail: "Exec.Argv[0]"})
		}
		if m.Mounts == nil {
			continue
		}
		for _, c := range r.Spec.Monitor.Containers {
			srcs, err := m.Mounts.Mounts(ctx, c)
			if err != nil {
				continue
			}
			for _, s := range srcs {
				addObs(it, dm.ObservedPath{Path: s, Source: dm.FromContainer, Detail: "container " + c})
			}
		}
	}
	var deps []dm.ExternalDep
	for p, obs := range observed {
		it := itemByPath[p]
		deps = append(deps, dm.ExternalDeps(it, obs, specOf[it.Service])...)
	}
	return deps, strays
}

func (m *Module) failed(ctx context.Context, info api.MonitorScanInfo, cause error) (api.MonitorScanInfo, error) {
	info.Complete, info.Error = false, cause.Error()
	info.FinishedAt = m.stamp()
	_ = m.Store.Write(ctx, func(tx port.Tx) error { _, err := tx.AddScan(scanRow(info)); return err })
	return info, cause
}

func scanRow(i api.MonitorScanInfo) port.MonitorScan {
	return port.MonitorScan{Mode: i.Mode, StartedAt: i.StartedAt, Finished: i.FinishedAt, Complete: i.Complete,
		Entries: i.Entries, Findings: i.Findings, Error: i.Error}
}

// persist records items, findings and the scan in one write, resolves
// what two complete full scans no longer saw, then notifies admins of
// fresh warnings.
func (m *Module) persist(ctx context.Context, info api.MonitorScanInfo, items []dm.Item, fs []dm.Finding) (api.MonitorScanInfo, error) {
	fs = dm.Dedupe(fs)
	info.Findings = len(fs)
	var fresh []dm.Finding
	err := m.Store.Write(ctx, func(tx port.Tx) error {
		fresh = fresh[:0]
		if err := tx.PutItems(items, info.StartedAt, true); err != nil {
			return err
		}
		for _, f := range fs {
			isNew, err := tx.PutFinding(f, info.StartedAt)
			if err != nil {
				return err
			}
			if isNew {
				fresh = append(fresh, f)
			}
		}
		if info.Mode == ModeFull && info.Complete {
			prev, err := tx.LastScans(ModeFull, 5)
			if err != nil {
				return err
			}
			for _, p := range prev {
				if p.Complete && p.Error == "" {
					if _, err := tx.ResolveFindings(p.StartedAt, info.StartedAt, nil); err != nil {
						return err
					}
					break
				}
			}
		}
		info.New = len(fresh)
		info.FinishedAt = m.stamp()
		_, err := tx.AddScan(scanRow(info))
		return err
	})
	if err != nil {
		return info, err
	}
	for _, f := range fresh {
		if f.Severity != dm.SevWarn {
			continue
		}
		m.Env.Notify(ctx, notify.Draft{Topic: "monitor." + string(f.Kind), Severity: notify.Warn, Subject: f.Subject,
			Title: clip(fmt.Sprintf("%s: %s", f.Kind, f.Subject), notify.MaxTitle), Body: clip(f.Detail, notify.MaxBody),
			Audience: notify.Audience{Kind: notify.Admins}, DedupeKey: "monitor:" + f.Key})
		m.Env.Events.Publish(ctx, "monitor.finding", f.Subject, string(f.Kind))
	}
	if info.Mode == ModeFull && !info.Complete {
		m.Env.Notify(ctx, notify.Draft{Topic: "monitor.incomplete", Severity: notify.Warn, Subject: m.Env.Layout.Root,
			Title: "monitor scan stopped at a limit", Body: fmt.Sprintf("%d entries seen; some of the tree was not scanned", info.Entries),
			Audience: notify.Audience{Kind: notify.Admins}, DedupeKey: "monitor.incomplete"})
	}
	return info, nil
}

// overflow handles lost tree events: a full scan and a warning.
func (m *Module) overflow(ctx context.Context) {
	m.Env.Notify(ctx, notify.Draft{Topic: "monitor.overflow", Severity: notify.Warn, Subject: m.Env.Layout.Root,
		Title: "monitor lost file events; rescanning", Audience: notify.Audience{Kind: notify.Admins}, DedupeKey: "monitor.overflow"})
	m.full(ctx)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
