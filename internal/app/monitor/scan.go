package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/discovery"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Scan modes.
const (
	ModeFull        = "full"
	ModeIncremental = "incremental"
	ModeScoped      = "scoped" // a full scan of part of the roots and runtimes: its absences resolve nothing
)

func (m *Module) services(ctx context.Context) ([]machine.Service, error) {
	return m.Services.All(ctx)
}

// resolved is one attribution of the service roots: the roots it was
// made against, the items, the runtime objects and the layout hint
// about the root itself.
type resolved struct {
	roots  layout.Catalog
	items  []dm.Item
	layout []dm.Finding
}

// resolve lists every service root in scope down to its service level
// and the install root's own entries, lists the runtime objects in
// scope, and attributes them (discovery.Resolve). A root whose directory
// does not exist yet (a managed root before its first service) has no
// entries.
func (m *Module) resolve(ctx context.Context, recs []machine.Service, scope discovery.Scope) (resolved, error) {
	cat, err := m.Roots.Catalog(ctx)
	if err != nil {
		return resolved{}, err
	}
	if err := scope.Check(cat.Roots()); err != nil {
		return resolved{}, err
	}
	var roots []layout.ServiceRoot
	for _, r := range cat.Roots() {
		if scope.Root(r) {
			roots = append(roots, r)
		}
	}
	var entries []discovery.Entry
	for _, r := range roots {
		raw, err := m.Scanner.Items(ctx, r.Path, r.Depth())
		if errors.Is(err, fault.NotFound) {
			continue
		}
		if err != nil {
			return resolved{}, err
		}
		for _, t := range raw {
			if !scope.Covers(t.Path) {
				continue
			}
			entries = append(entries, discovery.Entry{Root: r.Name, Rel: t.Rel, Path: t.Path, IsDir: t.IsDir, UID: t.UID, GID: t.GID, Mode: t.Mode})
		}
	}
	res := discovery.Resolve(discovery.Input{Root: m.Env.Layout.Root, Roots: roots, Entries: entries, Services: recs, Objects: m.objectsSeen(ctx, scope)})
	out := resolved{roots: cat, items: dm.Items(res.Dirs)}
	if !scope.All {
		return out, nil // the install root's layout and the object table are everything's
	}
	top, err := m.Scanner.Items(ctx, m.Env.Layout.Root, 1)
	if err != nil {
		return resolved{}, err
	}
	var topPaths []string
	for _, t := range top {
		topPaths = append(topPaths, t.Path)
	}
	m.objMu.Lock()
	m.objects = res.Objects
	m.objMu.Unlock()
	out.layout = dm.LayoutFinding(m.Env.Layout.Root, topPaths, cat)
	return out, nil
}

// objectsSeen lists the runtime objects the ready runtimes in scope
// discover (spi.Discoverer), as discovery objects named by their runtime
// object identity (internal/runtimes): Docker's compose projects and
// containers, Kubernetes' workloads. Units are not listed here: the
// scan judges them on their own (UnitFindings).
func (m *Module) objectsSeen(ctx context.Context, scope discovery.Scope) []discovery.Object {
	if m.Runtimes == nil {
		return nil
	}
	var out []discovery.Object
	for _, d := range m.Runtimes.Discoverers() {
		if !scope.Runtime(string(d.Kind())) || d.Probe(ctx).State != spi.RuntimeReady {
			continue
		}
		cs, err := d.Discover(ctx)
		if err != nil {
			m.log().Warn("monitor: list runtime objects", "runtime", d.Kind(), "err", err)
			continue
		}
		for _, c := range cs {
			if o, ok := objectOf(c); ok {
				out = append(out, o)
			}
		}
	}
	return out
}

// objectOf is a discovered candidate as a discovery object (ok false
// for a candidate that is not an object of the attribution: a unit).
func objectOf(c spi.Candidate) (discovery.Object, bool) {
	switch {
	case c.Source == spi.SourceCompose && c.Ref.Docker != nil:
		return discovery.Object{Runtime: runtimes.Docker, Kind: discovery.ObjectProject, Name: c.Ref.Docker.Project, Anchors: c.Anchors}, true
	case c.Source == spi.SourceContainer && c.Ref.Docker != nil:
		o := discovery.Object{Runtime: runtimes.Docker, Kind: discovery.ObjectContainer, Name: c.Ref.Docker.Name, Anchors: c.Anchors}
		if c.Docker != nil && !c.Docker.Oneoff {
			o.Project = c.Docker.Project // a one-off run is not a member
		}
		return o, true
	case c.Source == spi.SourceWorkload && c.Ref.Kube != nil:
		k := c.Ref.Kube
		return discovery.Object{Runtime: runtimes.Kube, Kind: discovery.ObjectWorkload, Name: k.Name, Namespace: k.Namespace, Workload: k.Kind, Anchors: c.Anchors}, true
	}
	return discovery.Object{}, false
}

// Incremental relists the items (cheap: the roots down to their service
// level) and records unregistered ones; it never resolves anything.
func (m *Module) Incremental(ctx context.Context) (api.MonitorScanInfo, error) {
	m.scanMu.Lock()
	defer m.scanMu.Unlock()
	info := api.MonitorScanInfo{Mode: ModeIncremental, StartedAt: m.stamp(), Complete: true}
	info = m.withLimits(info)
	recs, err := m.services(ctx)
	if err != nil {
		return info, err
	}
	res, err := m.resolve(ctx, recs, discovery.Everything())
	if err != nil {
		return m.failed(ctx, info, err)
	}
	info.Entries = len(res.items)
	return m.persist(ctx, info, res.items, append(dm.UnregisteredFindings(res.items), res.layout...))
}

// Scan scans what scope covers: items, a bounded deep walk of every
// item, external dependencies of processes, containers and specs, units
// pointing into the root (when systemd is in scope), stray listeners and
// declared paths. A scan of everything is mode full: findings absent
// from two consecutive complete full scans are resolved; any narrower
// scan is mode scoped and resolves nothing (it neither marks items gone).
func (m *Module) Scan(ctx context.Context, scope discovery.Scope) (api.MonitorScanInfo, error) {
	m.scanMu.Lock()
	defer m.scanMu.Unlock()
	info := api.MonitorScanInfo{Mode: ModeFull, StartedAt: m.stamp(), Complete: true}
	if !scope.All {
		info.Mode = ModeScoped
	}
	info = m.withLimits(info)
	recs, err := m.services(ctx)
	if err != nil {
		return info, err
	}
	res, err := m.resolve(ctx, recs, scope)
	if err != nil {
		if fault.KindOf(err) == fault.Invalid {
			return info, err // a scope that names nothing is the caller's
		}
		return m.failed(ctx, info, err)
	}
	items := res.items
	fs := append(dm.UnregisteredFindings(items), res.layout...)
	lim := m.limits()
	for i := range items {
		it := &items[i]
		if !deepWalked(*it) {
			continue
		}
		left := lim
		left.MaxEntries = lim.MaxEntries - info.Entries
		if left.MaxEntries <= 0 {
			info.Complete = false // the scan's own budget is spent: everything after is unseen
			break
		}
		complete, err := m.Scanner.Walk(ctx, it.Path, left, nil, func(e spi.Entry) error {
			info.Entries++
			fs = append(fs, dm.EntryFindings(*it, entry(e))...)
			return nil
		})
		if err != nil {
			if ctx.Err() != nil {
				return info, ctx.Err()
			}
			m.log().Warn("monitor: walk", "item", it.Path, "err", err)
			it.Truncated = true
			info.Complete = false
			if info.Error == "" {
				info.Error = err.Error()
			}
			continue
		}
		// one deep tree truncates its item only; a walk that spent the
		// scan's whole entry budget leaves the rest unseen
		it.Truncated = !complete
		if !complete && lim.MaxEntries > 0 && info.Entries >= lim.MaxEntries {
			info.Complete = false
		}
	}
	deps, strays := m.observe(ctx, res.roots, items, recs)
	fs = append(fs, dm.DepFindings(deps)...)
	fs = append(fs, dm.ListenerFindings(strays, recs, m.Env.Layout.Root, res.roots)...)
	if scope.Runtime(string(spi.RuntimeSystemd)) {
		fs = append(fs, dm.UnitFindings(m.unitRefs(ctx), recs, m.Env.Layout.Root)...)
	}
	for _, r := range recs {
		if r.Monitor.Enabled {
			fs = append(fs, dm.PathFindings(r.Name, m.pathStates(slices.DeleteFunc(slices.Clone(r.Monitor.Paths), func(p string) bool { return !scope.Covers(p) })), -1, -1)...)
		}
	}
	return m.persist(ctx, info, items, fs)
}

// deepWalked: the deep walk looks into a service's directory and into an
// unregistered directory of a managed root; never into an ignored entry,
// a group directory, one an unclaimed runtime object explains (its
// object is reported, not its files) or a watched root's entries.
func deepWalked(it dm.Item) bool {
	switch {
	case !it.IsDir:
		return false
	case it.Category == dm.Service:
		return true
	case it.Category == dm.Unregistered:
		return it.Severity == dm.SevWarn
	}
	return false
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

// owner finds the item (at a root's service level) a path belongs to.
func owner(items []dm.Item, p string) (dm.Item, bool) {
	for _, it := range items {
		if (it.Category == dm.Service || it.Category == dm.Unregistered) && validate.Within(it.Path, p) {
			return it, true
		}
	}
	return dm.Item{}, false
}

// collect reads a service's object through its runtime's collection
// adapters (module.Collect).
func (m *Module) collect(ctx context.Context, r machine.Ref) (module.Collected, error) {
	if m.Observers == nil {
		return module.Collected{}, fault.User(fault.Unsupported, "err.detail.service.no_runtime_observers", nil, "no runtime observers")
	}
	return module.Collect(ctx, m.Observers, r)
}

// observe gathers external dependencies (processes, runtime mounts, specs)
// and listening processes running from below the root.
func (m *Module) observe(ctx context.Context, roots layout.Catalog, items []dm.Item, recs []machine.Service) ([]dm.ExternalDep, []dm.StrayListener) {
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
		it := dm.Item{Path: r.Dir(roots), Root: r.Home, Group: r.Group, Name: r.Name, Category: dm.Service, Services: []string{r.Name}}
		itemOf[r.Name] = it
	}
	observed := map[string][]dm.ObservedPath{} // item path → paths
	itemByPath := map[string]dm.Item{}
	addObs := func(it dm.Item, o ...dm.ObservedPath) {
		key := it.Path
		if key == "" {
			key = "service:" + it.Service() // a service without a directory
		}
		itemByPath[key] = it
		observed[key] = append(observed[key], o...)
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
						if found && it.Service() != "" {
							it = itemOf[it.Service()]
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
		if r.Ref.Kind == "" {
			continue
		}
		if col, err := m.collect(ctx, r.Ref); err == nil {
			for _, hp := range col.Paths {
				addObs(it, dm.ObservedPath{Path: hp.Path, Source: dm.FromRuntime, Detail: hp.Detail})
			}
		}
	}
	var deps []dm.ExternalDep
	for p, obs := range observed {
		it := itemByPath[p]
		spec := specOf[it.Service()]
		if spec != nil && !spec.Monitor.Enabled {
			continue // the service's behavior is not checked (an automatic registration, until an admin turns it on)
		}
		deps = append(deps, dm.ExternalDeps(it, obs, spec, root)...)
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
		if err := tx.PutItems(items, info.StartedAt, info.Mode != ModeScoped); err != nil {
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
	var truncated []string
	for _, it := range items {
		if it.Truncated {
			truncated = append(truncated, it.Path)
		}
	}
	summary, err := json.Marshal(api.FsScanned{
		ScanID: scanID, Mode: info.Mode, Complete: info.Complete, Truncated: truncated, StartedAt: info.StartedAt,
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

// entry and procPaths read the scanner's and /proc's machine facts
// as the monitor's model.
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
