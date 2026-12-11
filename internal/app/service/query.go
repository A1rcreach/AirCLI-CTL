package service

import (
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
)

func (m *Module) records(ctx context.Context) ([]svc.Record, map[string]map[string]svc.Approval, error) {
	var recs []svc.Record
	apps := map[string]map[string]svc.Approval{}
	err := m.Store.Read(ctx, func(tx ports.Tx) error {
		var err error
		if recs, err = tx.ListServices(); err != nil {
			return err
		}
		for _, r := range recs {
			apps[r.Name] = map[string]svc.Approval{}
			for _, k := range []string{svc.ApprovalRunAs, svc.ApprovalSandbox} {
				if a, err := tx.GetApproval(r.Name, k); err == nil {
					apps[r.Name][k] = a
				} else if !errors.Is(err, ports.ErrNotFound) {
					return err
				}
			}
		}
		return nil
	})
	return recs, apps, err
}

type liveCtx struct {
	listening  map[int]bool
	containers map[string]bool
}

func (m *Module) liveContext(ctx context.Context) liveCtx {
	lc := liveCtx{listening: map[int]bool{}, containers: map[string]bool{}}
	if m.Ports != nil {
		if ps, err := m.Ports.Listening(); err == nil {
			for _, p := range ps {
				lc.listening[p] = true
			}
		}
	}
	if m.Containers != nil {
		if cs, err := m.Containers.Running(ctx); err == nil {
			lc.containers = cs
		}
	}
	return lc
}

// info builds the API view of a record including live state and drift.
func (m *Module) info(ctx context.Context, r svc.Record, apps map[string]svc.Approval, lc liveCtx) api.ServiceInfo {
	si := api.ServiceInfo{Name: r.Name, Kind: r.Kind, Origin: r.Origin, Unit: r.Unit, State: r.State, Revision: r.Revision,
		Privileged: m.privileged(r, apps), Target: svc.TargetDir(m.Env.Layout.Root, r.Spec), Note: r.Note}
	if r.Spec.User != "" {
		si.RunAs = r.Spec.User + ":" + r.Spec.Group
	}
	if r.Unit != "" {
		st, err := m.Units.Status(ctx, r.Unit)
		switch {
		case err == nil:
			si.ActiveState, si.SubState, si.FileState, si.NRestarts = st.ActiveState, st.SubState, st.UnitFileState, st.NRestarts
		case errors.Is(err, ports.ErrNotFound):
			si.ActiveState = "not-found"
		default:
			si.ActiveState = "unknown"
		}
	}
	si.Drift = m.drift(r, si, lc)
	return si
}

func (m *Module) drift(r svc.Record, si api.ServiceInfo, lc liveCtx) []string {
	var d []string
	switch {
	case r.Origin != svc.OriginRegistered && r.State == svc.StateInstalled:
		text, _, err := m.UnitFiles.Read(r.Unit)
		switch {
		case errors.Is(err, ports.ErrNotFound):
			d = append(d, "unit_missing")
		case err != nil:
			d = append(d, "unit_unreadable")
		case svc.TextDigest(text) != r.UnitDigest:
			d = append(d, "unit_modified")
		}
		if si.ActiveState != "active" && si.ActiveState != "activating" && si.ActiveState != "reloading" {
			d = append(d, "not_active")
		}
		if si.FileState != "enabled" && si.FileState != "" {
			d = append(d, "not_enabled")
		}
	case r.Origin == svc.OriginRegistered:
		if r.Unit != "" && si.ActiveState == "not-found" {
			d = append(d, "unit_missing")
		}
		for _, p := range r.Spec.Ports {
			if !lc.listening[p] {
				d = append(d, "port_closed:"+strconv.Itoa(p))
			}
		}
		for _, c := range r.Spec.Containers {
			if !lc.containers[c] {
				d = append(d, "container_down:"+c)
			}
		}
	}
	return d
}

func (m *Module) list(c *kit.Call) (any, error) {
	p := c.Params.(*api.ServiceListParams)
	recs, apps, err := m.records(c.Ctx)
	if err != nil {
		return nil, err
	}
	lc := m.liveContext(c.Ctx)
	out := api.ServiceListResult{Services: []api.ServiceInfo{}}
	byUnit := map[string]string{}
	for _, r := range recs {
		out.Services = append(out.Services, m.info(c.Ctx, r, apps[r.Name], lc))
		if r.Unit != "" {
			byUnit[r.Unit] = r.Origin
		}
	}
	if p.All {
		units, err := m.Units.List(c.Ctx, "*.service")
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
	return m.info(c.Ctx, rec, apps, m.liveContext(c.Ctx)), nil
}

// DriftCount counts services with drift (for health).
func (m *Module) DriftCount(ctx context.Context) (int, int, error) {
	recs, apps, err := m.records(ctx)
	if err != nil {
		return 0, 0, err
	}
	lc := m.liveContext(ctx)
	n := 0
	for _, r := range recs {
		if len(m.info(ctx, r, apps[r.Name], lc).Drift) > 0 {
			n++
		}
	}
	return n, len(recs), nil
}

// WatchedUnits returns units of services with a unit (for the event watcher).
func (m *Module) WatchedUnits(ctx context.Context) ([]string, error) {
	recs, _, err := m.records(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range recs {
		if r.Unit != "" && (r.State == svc.StateInstalled || r.Origin != svc.OriginManaged) {
			out = append(out, r.Unit)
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
	lc := m.liveContext(c.Ctx)
	res := api.StatusResult{Services: []api.ServiceInfo{}, Ports: []int{}}
	for _, r := range recs {
		si := m.info(c.Ctx, r, apps[r.Name], lc)
		if len(si.Drift) > 0 {
			res.Drift++
		}
		res.Services = append(res.Services, si)
	}
	for p := range lc.listening {
		res.Ports = append(res.Ports, p)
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
	if rec.Unit == "" {
		return nil, kit.Conflict("service %s has no unit", p.Name)
	}
	n := p.Lines
	if n <= 0 || n > 5000 {
		n = 100
	}
	lines, err := m.UnitFiles.Logs(c.Ctx, rec.Unit, n)
	if err != nil {
		return nil, err
	}
	secrets := svc.SecretValues(rec.Spec)
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, svc.Redact(l, secrets...))
	}
	return api.LogsResult{Lines: out}, nil
}

func (m *Module) unit(c *kit.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	text, _, err := m.UnitFiles.Read(rec.Unit)
	if err != nil {
		return nil, err
	}
	return api.UnitTextResult{Unit: rec.Unit, Text: string(text)}, nil
}

// backup archives the service directory, read by a child running as the
// service user (C3/L1), into a root-only partial file that is published as
// root:ops 0640 under <root>/backups/<name>/.
func (m *Module) backup(c *kit.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, apps, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := m.authorize(c.P, rec, apps); err != nil {
		return nil, err
	}
	user, group := rec.Spec.User, rec.Spec.Group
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
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceBackup), name, c.P.UID, map[string]string{"file": final}, nil)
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
	terr := m.Dropped.Tar(c.Ctx, ports.Cred{Uid: u.UID, Gid: g.GID}, target, w)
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
