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
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func (m *Module) records(ctx context.Context) ([]svc.Record, map[string]map[string]svc.Approval, error) {
	var recs []svc.Record
	apps := map[string]map[string]svc.Approval{}
	err := m.Store.Read(ctx, func(tx port.Tx) error {
		var err error
		if recs, err = tx.ListServices(); err != nil {
			return err
		}
		for _, r := range recs {
			apps[r.Name()] = map[string]svc.Approval{}
			for _, k := range []string{svc.ApprovalRunAs, svc.ApprovalSandbox} {
				if a, err := tx.GetApproval(r.Name(), k); err == nil {
					apps[r.Name()][k] = a
				} else if !errors.Is(err, port.ErrNotFound) {
					return err
				}
			}
		}
		return nil
	})
	return recs, apps, err
}

// drift returns the drifted fields per service (nil when not wired).
func (m *Module) drift(ctx context.Context) map[string][]string {
	if m.Drift == nil {
		return nil
	}
	d, err := m.Drift(ctx)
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

func (m *Module) list(c *kit.Call) (any, error) {
	p := c.Params.(*api.ServiceListParams)
	recs, apps, err := m.records(c.Ctx)
	if err != nil {
		return nil, err
	}
	drift := m.drift(c.Ctx)
	out := api.ServiceListResult{Services: []api.ServiceInfo{}}
	byUnit := map[string]string{}
	for _, r := range recs {
		out.Services = append(out.Services, m.info(c.Ctx, r, apps[r.Name()], drift))
		if r.UnitName() != "" {
			byUnit[r.UnitName()] = string(r.Origin)
		}
	}
	if p.All {
		if m.HostUnits == nil {
			return nil, kit.Map(port.ErrUnsupported)
		}
		units, err := m.HostUnits(c.Ctx)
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

func (m *Module) status(c *kit.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, apps, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	return m.info(c.Ctx, rec, apps, m.drift(c.Ctx)), nil
}

// show returns the contract, its facts and whether the installed artifact
// is behind the contract.
func (m *Module) show(c *kit.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, apps, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	f := svc.Classify(rec, kinds(apps), m.Env.Ops())
	res := api.ServiceShowResult{Info: m.info(c.Ctx, rec, apps, m.drift(c.Ctx)), Spec: SpecToAPI(rec.Spec),
		Plain: f.Plain, Approvals: f.Approvals}
	if rec.Origin != svc.OriginRegistered {
		if b, err := m.backend(rec); err == nil {
			if art, err := m.render(b, rec.Spec); err == nil {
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

func (m *Module) statusAll(c *kit.Call) (any, error) {
	recs, apps, err := m.records(c.Ctx)
	if err != nil {
		return nil, err
	}
	drift := m.drift(c.Ctx)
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

func (m *Module) logs(c *kit.Call) (any, error) {
	p := c.Params.(*api.ServiceLogsParams)
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if rec.UnitName() == "" {
		return nil, kit.Conflict("service %s has no unit", p.Name)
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

func (m *Module) unit(c *kit.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if rec.UnitName() == "" {
		return nil, kit.Conflict("service %s has no unit", name)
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
func (m *Module) backup(c *kit.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := kit.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	user, group := rec.Spec.Run.User, rec.Spec.Run.Group
	if user == "" {
		user, group = m.Env.OpsUser, m.Env.OpsGroup
	}
	u, err := m.Accounts.User(user)
	if err != nil {
		return nil, err
	}
	g, err := m.Accounts.Group(group)
	if err != nil {
		return nil, err
	}
	if u.UID == 0 || g.GID == 0 {
		return nil, kit.Unsafe("refusing to archive as uid/gid 0")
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
	if err := op.Undo(c.Ctx, journal.Step{Kind: journal.RemoveFile, Path: final}, journal.Step{Kind: journal.RemoveFile, Path: partial}); err != nil {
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
	if err := op.Commit(c.Ctx, nil); err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "service.backup", name, final)
	return api.OpResult{OpID: op.ID(), Message: "archive " + final, Detail: map[string]string{"path": final}}, nil
}

func desiredToAPI(d svc.Desired) api.DesiredState {
	return api.DesiredState{State: d.State, Enabled: d.Enabled, Policy: d.Policy}
}

// setDesired replaces the desired runtime state. It changes no artifact
// and no approval (the desired state is not part of the contract digest);
// reconcile compares against it from the next pass on.
func (m *Module) setDesired(c *kit.Call) (any, error) {
	p := c.Params.(*api.ServiceSetDesiredParams)
	rec, apps, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := kit.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	d := svc.Desired{State: p.Desired.State, Enabled: p.Desired.Enabled, Policy: p.Desired.Policy}
	if rec.Origin == svc.OriginRegistered && rec.UnitName() == "" && d.State != "" {
		return nil, kit.Invalid("service %s has no unit; its desired state cannot be %s", rec.Name(), d.State)
	}
	if err := d.Validate(rec.Origin); err != nil {
		return nil, err
	}
	if d.Policy == svc.PolicyAuto && !m.plain(rec, apps) {
		return nil, kit.Denied("policy auto is only for plain managed services (ops identity, strict hardening, no exceptions, not kind system)")
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceSetDesired), rec.Name(), c.Subject.UID, d, unchanged(rec))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	err = op.Commit(c.Ctx, func(tx port.Tx) error {
		rec.Spec.Desired = d
		rec.UpdatedAt = m.Env.Now().Unix()
		return tx.PutService(rec, rec.Revision)
	})
	if err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	m.publish(c.Ctx, "service.desired", rec.Name(), d.State+" policy="+d.Policy)
	return api.OpResult{OpID: op.ID(), Message: "desired state of " + rec.Name() + " updated"}, nil
}
