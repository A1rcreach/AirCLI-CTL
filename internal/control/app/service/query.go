package service

import (
	"context"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// phaseSince reads when the reconcile pass last saw each service's
// runtime phase change.
func (m *Module) phaseSince(ctx context.Context) (map[string]int64, error) {
	out := map[string]int64{}
	err := m.Store.Read(ctx, func(tx Repo) error {
		sts, err := tx.ListDrift()
		for _, st := range sts {
			out[st.Service] = st.PhaseSince
		}
		return err
	})
	return out, err
}

// records reads every record and its grants.
func (m *Module) records(ctx context.Context) ([]svc.Record, map[string]svc.Grants, error) {
	var recs []svc.Record
	apps := map[string]svc.Grants{}
	err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		if recs, err = tx.ListServices(); err != nil {
			return err
		}
		for _, r := range recs {
			a, err := tx.Grants(r.Name())
			if err != nil {
				return err
			}
			apps[r.Name()] = a
		}
		return nil
	})
	return recs, apps, err
}

// observed reads the machine facts of the named services (all registered
// ones when names is empty), by name.
func (m *Module) observed(ctx context.Context, names ...string) (map[string]api.ServiceObservation, api.StateServiceResult, error) {
	st, err := m.Machine.ServiceState(ctx, api.StateServiceParams{Names: names})
	out := map[string]api.ServiceObservation{}
	for _, o := range st.Services {
		out[o.Name] = o
	}
	return out, st, err
}

// info builds the API view of a record with its live state (ok false: the
// host agent could not be asked).
func (m *Module) info(r svc.Record, apps svc.Grants, ops svc.Identity, roots svc.Roots, o api.ServiceObservation, ok bool, phaseSince int64) api.ServiceInfo {
	s := r.Spec
	si := api.ServiceInfo{Name: s.Name, Home: s.Home, Group: s.Group, Auto: r.Auto, Pinned: r.Pinned, Origin: string(r.Origin), Runtime: string(s.Runtime.Kind), Ref: wireRef(s),
		Installed: r.Installed, Revision: r.Revision, ChangedAt: max(r.UpdatedAt, phaseSince), Privileged: !svc.Classify(r, apps.Kinds(), ops).Plain, Note: r.Note,
		Ports: s.ListenPorts, DependsOn: s.DependsOn}
	if r.Renders() {
		si.Target, _ = roots.Dir(s)
	} else {
		si.Target = strings.Join(r.Monitor.Paths, ",")
	}
	d := desiredToAPI(s.Desired)
	si.Desired = &d
	if sd := s.Runtime.Systemd; sd != nil && sd.Run.User != "" {
		si.RunAs = sd.Run.User + ":" + sd.Run.Group
	}
	switch {
	case !ok:
		si.Phase, si.Reason = "unknown", "the host agent could not be asked"
	case o.Error != "":
		si.Phase, si.Reason = "unknown", o.Error
	default:
		caps := capabilities(r, o.Capabilities)
		si.Phase, si.Reason, si.Native, si.Capabilities = o.Phase, o.Reason, &o.Native, &caps
	}
	return si
}

// infos builds the API view of every record.
func (m *Module) infos(ctx context.Context) ([]api.ServiceInfo, []svc.Record, api.StateServiceResult, error) {
	recs, apps, err := m.records(ctx)
	if err != nil {
		return nil, nil, api.StateServiceResult{}, err
	}
	ops, h, err := m.ops(ctx)
	if err != nil {
		return nil, nil, api.StateServiceResult{}, err
	}
	since, err := m.phaseSince(ctx)
	if err != nil {
		return nil, nil, api.StateServiceResult{}, err
	}
	obs, st, oerr := m.observed(ctx)
	out := []api.ServiceInfo{}
	for _, r := range recs {
		o, ok := obs[r.Name()]
		out = append(out, m.info(r, apps[r.Name()], ops, h.Roots, o, ok && oerr == nil, since[r.Name()]))
	}
	return out, recs, st, nil
}

func (m *Module) list(c *module.Call) (any, error) {
	infos, _, _, err := m.infos(c.Ctx)
	if err != nil {
		return nil, err
	}
	return api.ServiceListResult{Services: infos}, nil
}

// ServiceList and ServiceShow are the list and show views read by the
// control plane itself (control/app/reconcile), without a caller.
func (m *Module) ServiceList(ctx context.Context) (api.ServiceListResult, error) {
	r, err := m.list(&module.Call{Ctx: ctx, Params: &api.Empty{}})
	if err != nil {
		return api.ServiceListResult{}, err
	}
	return r.(api.ServiceListResult), nil
}

func (m *Module) ServiceShow(ctx context.Context, name string) (api.ServiceShowResult, error) {
	r, err := m.show(&module.Call{Ctx: ctx, Params: &api.NameParams{Name: name}})
	if err != nil {
		return api.ServiceShowResult{}, err
	}
	return r.(api.ServiceShowResult), nil
}

// one builds the API view of one record.
func (m *Module) one(ctx context.Context, rec svc.Record, apps svc.Grants) (api.ServiceInfo, api.ServiceObservation, error) {
	ops, h, err := m.ops(ctx)
	if err != nil {
		return api.ServiceInfo{}, api.ServiceObservation{}, err
	}
	since, err := m.phaseSince(ctx)
	if err != nil {
		return api.ServiceInfo{}, api.ServiceObservation{}, err
	}
	obs, _, oerr := m.observed(ctx, rec.Name())
	o, ok := obs[rec.Name()]
	return m.info(rec, apps, ops, h.Roots, o, ok && oerr == nil, since[rec.Name()]), o, nil
}

func (m *Module) status(c *module.Call) (any, error) {
	rec, apps, err := m.load(c.Ctx, c.Params.(*api.NameParams).Name)
	if err != nil {
		return nil, err
	}
	si, _, err := m.one(c.Ctx, rec, apps)
	return si, err
}

// show returns the contract, its facts and whether the installed artifact
// is behind the contract.
func (m *Module) show(c *module.Call) (any, error) {
	rec, apps, err := m.load(c.Ctx, c.Params.(*api.NameParams).Name)
	if err != nil {
		return nil, err
	}
	ops, h, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	si, o, err := m.one(c.Ctx, rec, apps)
	if err != nil {
		return nil, err
	}
	f := svc.Classify(rec, apps.Kinds(), ops)
	res := api.ServiceShowResult{ID: rec.ID, Info: si, Spec: SpecToAPI(rec.Spec), Monitor: monitorToAPI(rec.Monitor), Plain: f.Plain, Grants: f.Grants,
		Expected: expected(rec, h, o)}
	if rec.Renders() {
		if art, _, err := m.render(c.Ctx, rec.Spec); err == nil {
			res.ArtifactDigest = art.Digest
			res.Stale = rec.Installed && art.Digest != rec.ArtifactDigest
		}
	}
	return res, nil
}

// expected is what the installed record means on this machine.
func expected(rec svc.Record, h host, o api.ServiceObservation) api.ServiceExpected {
	e := api.ServiceExpected{UID: -1, GID: -1}
	if rec.Installed {
		e.InstalledDigest = rec.ArtifactDigest
		if dir, err := h.Roots.Dir(rec.Spec); rec.Renders() && err == nil {
			e.ExecStart = svc.LaunchArgv(dir, h.CredExec, rec.Spec)
		}
	}
	if rec.Spec.RunAs().User != "" && o.Name != "" {
		e.UID, e.GID = o.RunUID, o.RunGID
	}
	return e
}

func (m *Module) statusAll(c *module.Call) (any, error) {
	infos, _, st, err := m.infos(c.Ctx)
	if err != nil {
		return nil, err
	}
	res := api.StatusResult{Services: infos, Ports: []int{}}
	for _, l := range st.Listeners {
		res.Ports = append(res.Ports, l.Port)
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
	return m.Machine.Logs(c.Ctx, api.StateLogsParams{Service: rec.Name(), Tail: p.Tail, Since: p.Since, Cursor: p.Cursor})
}

// stats samples the service's resources.
func (m *Module) stats(c *module.Call) (any, error) {
	rec, _, err := m.load(c.Ctx, c.Params.(*api.NameParams).Name)
	if err != nil {
		return nil, err
	}
	return m.Machine.Stats(c.Ctx, api.StateStatsParams{Service: rec.Name()})
}

// candidates lists what the runtimes have that no service records.
func (m *Module) candidates(c *module.Call) (any, error) {
	recs, _, err := m.records(c.Ctx)
	if err != nil {
		return nil, err
	}
	all, err := m.Machine.Candidates(c.Ctx)
	if err != nil {
		return nil, err
	}
	out := api.CandidatesResult{Candidates: []api.Candidate{}, Runtimes: all.Runtimes}
	if out.Runtimes == nil {
		out.Runtimes = []api.CandidateRuntime{}
	}
	for _, x := range all.Candidates {
		x.Service = claimant(recs, x)
		out.Candidates = append(out.Candidates, x)
	}
	return out, nil
}

// claimant is the service that claims candidate x ("" = none): the
// service of the same object or, for a Docker object, of a part of it
// (a project's member container, a container's project).
func claimant(recs []svc.Record, x api.Candidate) string {
	if x.Ref.Docker != nil {
		o := DockerObject{Spec: svc.DockerSpec{Project: x.Ref.Docker.Project, Container: x.Ref.Docker.Name, ID: x.Ref.Docker.ID}, Cand: x}
		who, _ := claimedBy(recs, o, "")
		return who
	}
	if x.Source == "process" {
		return ""
	}
	for _, r := range recs {
		if refKey(wireRef(r.Spec)) == refKey(x.Ref) {
			return r.Name()
		}
	}
	return ""
}

// refKey identifies a runtime object (a unit by name, a compose project
// and a container by name, a workload by its UID).
func refKey(r api.RuntimeRef) string {
	switch {
	case r.Systemd != nil:
		return r.Kind + "/" + r.Systemd.Unit
	case r.Docker != nil && r.Docker.Project != "":
		return r.Kind + "/compose/" + r.Docker.Project
	case r.Docker != nil:
		return r.Kind + "/" + r.Docker.Name // the name: a recreated container is the same object
	case r.Kube != nil:
		return r.Kind + "/" + r.Kube.UID
	}
	return r.Kind
}

// refLabel names a runtime object for a message.
func refLabel(r api.RuntimeRef) string {
	switch {
	case r.Systemd != nil:
		return "unit " + r.Systemd.Unit
	case r.Docker != nil && r.Docker.Project != "":
		return "compose project " + r.Docker.Project
	case r.Docker != nil:
		return "container " + r.Docker.Name
	case r.Kube != nil:
		return "workload " + r.Kube.Namespace + "/" + r.Kube.Kind + "/" + r.Kube.Name
	}
	return r.Kind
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
	o, err := m.observe(c.Ctx, name, true)
	if err != nil {
		return nil, err
	}
	if o.Artifact == "" {
		return nil, fault.New(fault.NotFound, "service %s has no AirCreach drop-in (not installed)", name)
	}
	return api.UnitTextResult{Unit: rec.UnitName(), Text: o.Artifact}, nil
}

// builtinList is the overview of the built-in services' units: the list
// is business data; the host agent reports the units' state.
func (m *Module) builtinList(c *module.Call) (any, error) {
	res := api.BuiltinListResult{Services: []api.BuiltinService{}}
	h, err := m.Machine.Host(c.Ctx)
	if err != nil {
		return nil, err
	}
	var units []string
	for _, b := range Builtins {
		if u := h.Units[b.Name]; u != "" {
			units = append(units, u)
		}
	}
	if len(units) == 0 {
		return res, nil
	}
	us, err := m.Machine.UnitState(c.Ctx, api.StateUnitsParams{Units: units})
	if err != nil {
		return nil, err
	}
	byUnit := map[string]api.UnitFact{}
	for _, u := range us.Units {
		byUnit[u.Unit] = u
	}
	for _, b := range Builtins {
		name := h.Units[b.Name]
		if name == "" {
			continue
		}
		u := byUnit[name]
		load := u.LoadState
		if !u.Present && load == "" {
			load = "not-found"
		}
		res.Services = append(res.Services, api.BuiltinService{Name: b.Name, Unit: name, LoadState: load,
			ActiveState: u.ActiveState, SubState: u.SubState, MainPID: u.MainPID, Manage: b.Manage})
	}
	return res, nil
}

func desiredToAPI(d svc.Desired) api.DesiredState {
	return api.DesiredState{State: d.State, Enabled: d.Enabled, Policy: d.Policy}
}
