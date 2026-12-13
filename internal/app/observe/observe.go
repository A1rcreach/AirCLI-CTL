// Package observe answers the CTL service's machine reads over the link:
// state.service (what the machine reports for the registered services —
// unit state, the unit's configured identity and ExecStart, the main
// process's identity, drop-ins and the artifact digest — plus the host's
// listening sockets and running containers), state.units (any unit by
// name: built-in services, a unit name before a create), state.logs (a
// unit's journal, redacted), state.host (the machine layout) and
// state.accounts (passwd and group). Machine
// facts only, never a business expectation: the CTL service compares them
// with its own records.
package observe

import (
	"context"
	"errors"
	"slices"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

var Contract = module.Contract{Module: "observe", Requires: []module.Name{"service.registry"}}

// Registry lists the daemon's service registrations.
type Registry interface {
	All(ctx context.Context) ([]machine.Service, error)
}

// Host is the machine layout state.host reports.
type Host struct {
	Root, OpsUser, OpsGroup, CredExec, Backups string
	// Keys is the directory of generated key pairs (one subdirectory per user).
	Keys string
	// State is the state directory (secret files lie under it).
	State string
	// Units are the units of airctl's own services by name.
	Units map[string]string
	// GatewayGroup is the gateway's group, PlacementRoot where
	// system.cert.place writes ("" when not configured).
	GatewayGroup, PlacementRoot string
}

type Module struct {
	// Root is the managed root: a service's directory lies below it.
	Root       string
	Registry   Registry
	Backends   spi.Backends
	Units      spi.UnitObserver
	Procs      spi.Processes
	Containers spi.Containers
	Directory  spi.Directory
	Dropped    spi.Dropped
	Files      spi.Files
	Creds      spi.Creds
	Host       Host
}

func (m *Module) Ops() []module.OpDef {
	link, r, sys := access.LinkOnly, module.Read, module.SystemResource
	return []module.OpDef{
		{Op: api.OpStateService, Class: link, Effect: r, Resource: sys, Handler: m.state},
		{Op: api.OpStateUnits, Class: link, Effect: r, Resource: sys, Handler: m.units},
		{Op: api.OpStateLogs, Class: link, Effect: r, Resource: sys, Handler: m.logs},
		{Op: api.OpStateHost, Class: link, Effect: r, Resource: sys, Handler: m.host},
		{Op: api.OpStateAccounts, Class: link, Effect: r, Resource: sys, Handler: m.accounts},
		{Op: api.OpStateAuthKeys, Class: link, Effect: r, Resource: sys, Handler: m.authKeys},
	}
}

func (m *Module) state(c *module.Call) (any, error) {
	p := c.Params.(*api.StateServiceParams)
	for _, n := range p.Names {
		if err := validate.ServiceName(n); err != nil {
			return nil, err
		}
	}
	regs, err := m.Registry.All(c.Ctx)
	if err != nil {
		return nil, err
	}
	res := api.StateServiceResult{Services: []api.ServiceObservation{}, Listeners: []api.ListenerFact{}, Containers: map[string]bool{}}
	found := map[string]bool{}
	for _, s := range regs {
		if len(p.Names) > 0 && !slices.Contains(p.Names, s.Name) {
			continue
		}
		found[s.Name] = true
		res.Services = append(res.Services, m.observe(c.Ctx, s, p.Artifacts))
	}
	for _, n := range p.Names {
		if !found[n] {
			return nil, fault.New(fault.NotFound, "service %s is not registered", n)
		}
	}
	sort.Slice(res.Services, func(i, j int) bool { return res.Services[i].Name < res.Services[j].Name })
	if ls, err := m.Procs.Listeners(); err == nil {
		for _, l := range ls {
			res.Listeners = append(res.Listeners, api.ListenerFact{Port: l.Port, PID: l.PID, UID: l.UID, Unit: l.Unit})
		}
	}
	if m.Containers != nil {
		if cs, err := m.Containers.Running(c.Ctx); err == nil {
			res.Containers = cs
		}
	}
	return res, nil
}

// observe asks the service's backend; a failure is reported in the entry.
func (m *Module) observe(ctx context.Context, s machine.Service, artifact bool) api.ServiceObservation {
	o := api.ServiceObservation{Name: s.Name, Backend: s.Backend, Unit: s.Unit, RunUID: -1, RunGID: -1}
	if s.RunUser != "" && m.Directory != nil {
		if u, err := m.Directory.User(s.RunUser); err == nil {
			o.RunUID = int64(u.UID)
		}
		if g, err := m.Directory.Group(s.RunGroup); err == nil {
			o.RunGID = int64(g.GID)
		}
	}
	b, err := m.Backends.For(s.Backend)
	if err != nil {
		o.Error = err.Error()
		return o
	}
	ob, err := b.Observe(ctx, spi.Target{Unit: s.Unit, Program: s.Program, Dirs: append([]string{s.Dir(m.Root)}, s.Monitor.Paths...)})
	if err != nil {
		o.Error = err.Error()
		return o
	}
	o.Present, o.LoadState, o.ActiveState, o.SubState, o.UnitFileState = ob.Present, ob.LoadState, ob.ActiveState, ob.SubState, ob.UnitFileState
	o.DropIns, o.ExecStart = ob.DropIns, ob.ExecStart
	if ob.Artifact != nil {
		o.ArtifactDigest = sha256hex.Sum(ob.Artifact)
	}
	o.User, o.Group, o.MainPID, o.NRestarts = ob.User, ob.Group, ob.MainPID, ob.NRestarts
	if ob.MainPID > 0 && m.Procs != nil {
		if pi, err := m.Procs.Process(ob.MainPID); err == nil {
			o.Process = &api.ProcessFact{PID: pi.PID, UID: pi.UID, GID: pi.GID, Unit: pi.Unit}
		}
	}
	if artifact && s.Unit != "" && ob.Artifact != nil {
		o.Artifact = string(ob.Artifact)
	}
	return o
}

// units reads units by name, or every .service unit.
func (m *Module) units(c *module.Call) (any, error) {
	p := c.Params.(*api.StateUnitsParams)
	res := api.StateUnitsResult{Units: []api.UnitFact{}}
	if p.All {
		if len(p.Units) > 0 {
			return nil, fault.New(fault.Invalid, "state.units takes units or all, not both")
		}
		list, err := m.Units.List(c.Ctx, "*.service")
		if err != nil {
			return nil, err
		}
		for _, u := range list {
			res.Units = append(res.Units, api.UnitFact{Unit: u.Name, Present: true, LoadState: "loaded",
				ActiveState: u.ActiveState, SubState: u.SubState, UnitFileState: u.FileState})
		}
		sort.Slice(res.Units, func(i, j int) bool { return res.Units[i].Unit < res.Units[j].Unit })
		return res, nil
	}
	if len(p.Units) > 64 {
		return nil, fault.New(fault.Invalid, "at most 64 units")
	}
	for _, u := range p.Units {
		if err := validate.UnitName(u); err != nil {
			return nil, err
		}
		st, err := m.Units.Status(c.Ctx, u)
		if err != nil && !errors.Is(err, fault.NotFound) {
			return nil, err
		}
		present := err == nil && st.LoadState != "" && st.LoadState != "not-found"
		res.Units = append(res.Units, api.UnitFact{Unit: u, Present: present, LoadState: st.LoadState,
			ActiveState: st.ActiveState, SubState: st.SubState, UnitFileState: st.UnitFileState, MainPID: st.MainPID})
	}
	return res, nil
}

// logs reads the last journal lines of a registered service's unit,
// redacted.
func (m *Module) logs(c *module.Call) (any, error) {
	p := c.Params.(*api.StateLogsParams)
	if err := validate.UnitName(p.Unit); err != nil {
		return nil, err
	}
	n := p.Lines
	if n <= 0 || n > 5000 {
		n = 100
	}
	regs, err := m.Registry.All(c.Ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(regs, func(s machine.Service) bool { return s.Unit == p.Unit })
	if i < 0 {
		return nil, fault.New(fault.NotFound, "unit %s belongs to no registered service", p.Unit)
	}
	b, err := m.Backends.For(regs[i].Backend)
	if err != nil {
		return nil, err
	}
	lines, err := b.Logs(c.Ctx, p.Unit, n)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, redact.Line(l))
	}
	return api.StateLogsResult{Lines: out}, nil
}

func (m *Module) host(*module.Call) (any, error) {
	h := m.Host
	units := map[string]string{}
	for k, v := range h.Units {
		if v != "" {
			units[k] = v
		}
	}
	return api.StateHostResult{Root: h.Root, OpsUser: h.OpsUser, OpsGroup: h.OpsGroup, CredExec: h.CredExec, Backups: h.Backups, State: h.State, KeyMode: m.Creds.KeyMode(), Units: units,
		GatewayGroup: h.GatewayGroup, PlacementRoot: h.PlacementRoot}, nil
}

func (m *Module) accounts(*module.Call) (any, error) {
	us, err := m.Directory.Users()
	if err != nil {
		return nil, err
	}
	gs, err := m.Directory.Groups()
	if err != nil {
		return nil, err
	}
	res := api.StateAccountsResult{Users: make([]api.HostUserFact, 0, len(us)), Groups: make([]api.HostGroupFact, 0, len(gs))}
	for _, u := range us {
		res.Users = append(res.Users, api.HostUserFact{Name: u.Name, UID: u.UID, GID: u.GID, Home: u.Home, Shell: u.Shell})
	}
	for _, g := range gs {
		members := g.Members
		if members == nil {
			members = []string{}
		}
		res.Groups = append(res.Groups, api.HostGroupFact{Name: g.Name, GID: g.GID, Members: members})
	}
	sort.Slice(res.Users, func(i, j int) bool { return res.Users[i].Name < res.Users[j].Name })
	sort.Slice(res.Groups, func(i, j int) bool { return res.Groups[i].Name < res.Groups[j].Name })
	return res, nil
}
