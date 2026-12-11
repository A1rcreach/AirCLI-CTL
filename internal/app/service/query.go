package service

import (
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func (m *Module) records(ctx context.Context) ([]svc.Record, map[string]map[string]svc.Approval, error) {
	var recs []svc.Record
	apps := map[string]map[string]svc.Approval{}
	err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		if recs, err = tx.ListServices(); err != nil {
			return err
		}
		for _, r := range recs {
			apps[r.Name()] = map[string]svc.Approval{}
			for _, k := range []string{svc.ApprovalRunAs, svc.ApprovalSandbox} {
				if a, err := tx.GetApproval(r.Name(), k); err == nil {
					apps[r.Name()][k] = a
				} else if !errors.Is(err, fault.NotFound) {
					return err
				}
			}
		}
		return nil
	})
	return recs, apps, err
}

// drift returns the drifted fields per service among recs.
func (m *Module) drift(ctx context.Context, recs []svc.Record, apps map[string]map[string]svc.Approval) map[string][]string {
	ks := make(map[string][]string, len(apps))
	for n, a := range apps {
		ks[n] = kinds(a)
	}
	d, err := m.Drift.DriftFields(ctx, recs, ks)
	if err != nil {
		return map[string][]string{}
	}
	return d
}

// info builds the API view of a record including live state and drift.
func (m *Module) info(ctx context.Context, r svc.Record, apps map[string]svc.Approval, drift map[string][]string) api.ServiceInfo {
	s := r.Spec
	si := api.ServiceInfo{Name: s.Name, Kind: s.Kind, Origin: string(r.Origin), Backend: string(s.Backend), Unit: s.Unit.Name,
		Installed: r.Installed, Revision: r.Revision, Privileged: !m.plain(r, apps), Note: r.Note, Drift: drift[s.Name],
		Ports: s.Monitor.Ports, DependsOn: s.DependsOn}
	if r.Origin == svc.OriginRegistered {
		si.Target = strings.Join(s.Monitor.Paths, ",")
	} else {
		si.Target = svc.TargetDir(m.Env.Layout.Root, s)
	}
	d := desiredToAPI(s.Desired)
	si.Desired = &d
	if s.Run.User != "" {
		si.RunAs = s.Run.User + ":" + s.Run.Group
	}
	if b, err := m.backend(r); err == nil {
		o, err := b.Observe(ctx, s)
		switch {
		case err != nil:
			si.ActiveState = "unknown"
		case s.Unit.Name != "" && !o.Present:
			si.ActiveState = "not-found"
		default:
			si.ActiveState, si.SubState, si.FileState, si.NRestarts = o.ActiveState, o.SubState, o.UnitFileState, o.NRestarts
		}
	}
	return si
}

func (m *Module) list(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceListParams)
	recs, apps, err := m.records(c.Ctx)
	if err != nil {
		return nil, err
	}
	drift := m.drift(c.Ctx, recs, apps)
	out := api.ServiceListResult{Services: []api.ServiceInfo{}}
	byUnit := map[string]string{}
	for _, r := range recs {
		out.Services = append(out.Services, m.info(c.Ctx, r, apps[r.Name()], drift))
		if r.UnitName() != "" {
			byUnit[r.UnitName()] = string(r.Origin)
		}
	}
	if p.All {
		units, err := m.HostUnits.List(c.Ctx, "*.service")
		if err != nil {
			return nil, err
		}
		sort.Slice(units, func(i, j int) bool { return units[i].Name < units[j].Name })
		for _, u := range units {
			class := byUnit[u.Name]
			if class == "" {
				class = "external"
			}
			out.Units = append(out.Units, api.UnitInfo{Name: u.Name, Class: class, ActiveState: u.ActiveState, SubState: u.SubState, FileState: u.FileState})
		}
	}
	return out, nil
}

func (m *Module) status(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, apps, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	return m.info(c.Ctx, rec, apps, m.drift(c.Ctx, []svc.Record{rec}, map[string]map[string]svc.Approval{name: apps})), nil
}

// show returns the contract, its facts and whether the installed artifact
// is behind the contract.
func (m *Module) show(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, apps, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	f := svc.Classify(rec, kinds(apps), m.Env.Ops())
	res := api.ServiceShowResult{Info: m.info(c.Ctx, rec, apps, m.drift(c.Ctx, []svc.Record{rec}, map[string]map[string]svc.Approval{name: apps})), Spec: SpecToAPI(rec.Spec),
		Plain: f.Plain, Approvals: f.Approvals}
	if rec.Origin != svc.OriginRegistered {
		if b, err := m.backend(rec); err == nil {
			if art, err := m.render(c.Ctx, b, rec.Spec); err == nil {
				res.ArtifactDigest = art.Digest
				res.Stale = rec.Installed && art.Digest != rec.ArtifactDigest
			}
		}
	}
	return res, nil
}

// WatchedUnits returns units of services with a unit (for the event watcher).
func (m *Module) WatchedUnits(ctx context.Context) ([]string, error) {
	recs, _, err := m.records(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range recs {
		if r.UnitName() != "" && r.Spec.Backend == svc.BackendSystemd && (r.Installed || r.Origin != svc.OriginManaged) {
			out = append(out, r.UnitName())
		}
	}
	sort.Strings(out)
	return out, nil
}

func (m *Module) statusAll(c *module.Call) (any, error) {
	recs, apps, err := m.records(c.Ctx)
	if err != nil {
		return nil, err
	}
	drift := m.drift(c.Ctx, recs, apps)
	res := api.StatusResult{Services: []api.ServiceInfo{}, Ports: []int{}}
	for _, r := range recs {
		si := m.info(c.Ctx, r, apps[r.Name()], drift)
		if len(si.Drift) > 0 {
			res.Drift++
		}
		res.Services = append(res.Services, si)
	}
	if m.Ports != nil {
		if ps, err := m.Ports.Listening(); err == nil {
			res.Ports = append(res.Ports, ps...)
		}
	}
	sort.Ints(res.Ports)
	return res, nil
}

func (m *Module) logs(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceLogsParams)
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if rec.UnitName() == "" {
		return nil, fault.New(fault.Conflict, "service %s has no unit", p.Name)
	}
	n := p.Lines
	if n <= 0 || n > 5000 {
		n = 100
	}
	b, err := m.backend(rec)
	if err != nil {
		return nil, err
	}
	lines, err := b.Logs(c.Ctx, rec.UnitName(), n)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, svc.Redact(l))
	}
	return api.LogsResult{Lines: out}, nil
}

func (m *Module) unit(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if rec.UnitName() == "" {
		return nil, fault.New(fault.Conflict, "service %s has no unit", name)
	}
	b, err := m.backend(rec)
	if err != nil {
		return nil, err
	}
	o, err := b.ReadArtifact(c.Ctx, rec.UnitName())
	if err != nil {
		return nil, err
	}
	return api.UnitTextResult{Unit: rec.UnitName(), Text: string(o.Body)}, nil
}

// backup archives the service directory, read by a child running as the
// service user (C3/L1), into a root-only partial file that is published as
// root:ops 0640 under <root>/backups/<name>/.
func (m *Module) backup(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := module.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	user, group := rec.Spec.Run.User, rec.Spec.Run.Group
	if user == "" {
		user, group = m.Env.OpsUser, m.Env.OpsGroup
	}
	u, err := m.Directory.User(user)
	if err != nil {
		return nil, err
	}
	g, err := m.Directory.Group(group)
	if err != nil {
		return nil, err
	}
	if u.UID == 0 || g.GID == 0 {
		return nil, fault.New(fault.Unsafe, "refusing to archive as uid/gid 0")
	}
	_, opsGID, err := m.opsIDs()
	if err != nil {
		return nil, err
	}
	target := svc.TargetDir(m.Env.Layout.Root, rec.Spec)
	dir := path.Join(m.Env.Layout.Archives(), name)
	file := fmt.Sprintf("%s-%s.tar.gz", name, m.Env.Now().UTC().Format("20060102T150405"))
	final := path.Join(dir, file)
	partial := path.Join(dir, "."+file+".partial")
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceBackup), name, c.Subject.UID, map[string]string{"file": final}, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	if err := op.Undo(c.Ctx, journal.RemoveFile(final), journal.RemoveFile(partial)); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	for _, d := range []string{m.Env.Layout.Archives(), dir} {
		if err := m.Files.EnsureDir(d, layout.BackupsMode, 0, opsGID); err != nil {
			return fail(err)
		}
	}
	w, err := m.Files.OpenCreate(partial, 0o600, 0, 0)
	if err != nil {
		return fail(err)
	}
	terr := m.Dropped.Tar(c.Ctx, port.Cred{UID: u.UID, GID: g.GID}, target, w)
	cerr := w.Close()
	if terr != nil {
		return fail(terr)
	}
	if cerr != nil {
		return fail(cerr)
	}
	if err := m.Files.SetOwnerMode(partial, layout.ArchiveMode, 0, opsGID); err != nil {
		return fail(err)
	}
	if err := m.Files.Rename(partial, final); err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	if err := op.Commit(c.Ctx); err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "service.backup", name, final)
	return api.OpResult{OpID: op.ID(), Message: "archive " + final, Detail: map[string]string{"path": final}}, nil
}

func desiredToAPI(d svc.Desired) api.DesiredState {
	return api.DesiredState{State: d.State, Enabled: d.Enabled, Policy: d.Policy}
}
