// Package observe answers the CTL service's machine reads over the link:
// state.service (what each registered service's runtime reports: its
// phase, the runtime's native view, what can be done with it now, the
// main process's identity and the artifact digest, plus the host's
// listening sockets and running containers), state.units (any unit by
// name), state.logs (a service's logs by cursor, redacted), state.stats
// (a resource sample), state.candidates (what could be adopted),
// state.host (the machine layout and the runtimes' availability) and
// state.accounts (passwd and group). Machine facts only, never a business
// expectation: the CTL service compares them with its own records.
package observe

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"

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

var Contract = module.Contract{Module: "observe", Requires: []module.Name{"service.registry"}, Emits: []string{"host"}}

// ProbeEvery is how often the runtimes' availability is probed.
const ProbeEvery = time.Minute

// Log bounds: one answer carries at most MaxLogLines lines and
// MaxLogBytes of text; without a tail DefaultLogLines are read.
const (
	MaxLogLines     = 2000
	MaxLogBytes     = 1 << 20
	DefaultLogLines = 100
)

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
	// PlacementRoot is where system.cert.place writes ("" when not
	// configured).
	PlacementRoot string
}

type Module struct {
	Env module.Env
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

	mu       sync.Mutex
	runtimes map[string]api.RuntimeStatus // the last probe (nil before the first)
}

func (m *Module) Ops() []module.OpDef {
	link, r, sys := access.LinkOnly, module.Read, module.SystemResource
	return []module.OpDef{
		{Op: api.OpStateService, Class: link, Effect: r, Resource: sys, Handler: m.state},
		{Op: api.OpStateUnits, Class: link, Effect: r, Resource: sys, Handler: m.units},
		{Op: api.OpStateLogs, Class: link, Effect: r, Resource: sys, Handler: m.logs},
		{Op: api.OpStateStats, Class: link, Effect: r, Resource: sys, Handler: m.stats},
		{Op: api.OpStateCandidates, Class: link, Effect: r, Resource: sys, Handler: m.candidates},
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

// observe asks the service's backend; a failure is the phase unknown
// with the error as reason.
func (m *Module) observe(ctx context.Context, s machine.Service, artifact bool) api.ServiceObservation {
	o := api.ServiceObservation{Name: s.Name, Runtime: s.Ref.Kind, Ref: module.WireRef(s.Ref), Phase: string(machine.PhaseUnknown), RunUID: -1, RunGID: -1,
		Capabilities: api.Capabilities{Ops: map[string]api.Support{}, Read: map[string]api.Support{}}}
	if s.RunUser != "" && m.Directory != nil {
		if u, err := m.Directory.User(s.RunUser); err == nil {
			o.RunUID = int64(u.UID)
		}
		if g, err := m.Directory.Group(s.RunGroup); err == nil {
			o.RunGID = int64(g.GID)
		}
	}
	fail := func(err error) api.ServiceObservation {
		o.Reason, o.Error = err.Error(), err.Error()
		return o
	}
	b, err := m.Backends.For(spi.RuntimeKind(s.Ref.Kind))
	if err != nil {
		return fail(err)
	}
	ref := module.BackendRef(s.Ref)
	ob, err := b.Observe(ctx, ref)
	if err != nil {
		return fail(err)
	}
	o.Present, o.RunUser = ob.Present, ob.RunUser
	if n := ob.Native.Systemd; n != nil {
		o.Native.Systemd = &api.SystemdNative{LoadState: n.LoadState, LoadError: n.LoadError, ActiveState: n.ActiveState, SubState: n.SubState,
			UnitFileState: n.UnitFileState, FragmentPath: n.FragmentPath, DropIns: n.DropIns, ExecStart: n.ExecStart, User: n.User, Group: n.Group,
			WorkingDir: n.WorkingDir, MainPID: n.MainPID, NRestarts: n.NRestarts, ExecMainStatus: n.ExecMainStatus, CanReload: n.CanReload}
		ph, why := machine.SystemdPhase(machine.SystemdState{LoadState: n.LoadState, LoadError: n.LoadError, ActiveState: n.ActiveState})
		o.Phase, o.Reason = string(ph), why
		if n.MainPID > 0 && m.Procs != nil {
			if pi, err := m.Procs.Process(n.MainPID); err == nil {
				o.Process = &api.ProcessFact{PID: pi.PID, UID: pi.UID, GID: pi.GID, Unit: pi.Unit}
			}
		}
	}
	o.Capabilities = WireCapabilities(b.Describe(ctx, ref, ob))
	if ph := machine.Phase(o.Phase); ob.Native.Systemd != nil {
		for a, s := range o.Capabilities.Ops {
			if s.OK && !ph.Allows(a) {
				o.Capabilities.Ops[a] = api.Support{Reason: "not while the service is " + o.Phase}
			}
		}
	}
	if ob.Artifact != nil {
		o.ArtifactDigest = sha256hex.Sum(ob.Artifact)
		if artifact {
			o.Artifact = string(ob.Artifact)
		}
	}
	return o
}

// WireCapabilities is a backend's capability descriptor on the wire.
func WireCapabilities(c spi.Capabilities) api.Capabilities {
	out := api.Capabilities{Ops: map[string]api.Support{}, Read: map[string]api.Support{}}
	for a, s := range c.Ops {
		out.Ops[string(a)] = api.Support{OK: s.OK, Reason: s.Reason}
	}
	for k, s := range c.Read {
		out.Read[k] = api.Support{OK: s.OK, Reason: s.Reason}
	}
	return out
}

// units reads units by name.
func (m *Module) units(c *module.Call) (any, error) {
	p := c.Params.(*api.StateUnitsParams)
	res := api.StateUnitsResult{Units: []api.UnitFact{}}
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

// registered finds a registration and its backend.
func (m *Module) registered(ctx context.Context, name string) (machine.Service, spi.Backend, error) {
	if err := validate.ServiceName(name); err != nil {
		return machine.Service{}, nil, err
	}
	regs, err := m.Registry.All(ctx)
	if err != nil {
		return machine.Service{}, nil, err
	}
	i := slices.IndexFunc(regs, func(s machine.Service) bool { return s.Name == name })
	if i < 0 {
		return machine.Service{}, nil, fault.New(fault.NotFound, "service %s is not registered", name)
	}
	b, err := m.Backends.For(spi.RuntimeKind(regs[i].Ref.Kind))
	return regs[i], b, err
}

// logs reads a registered service's logs by cursor, redacted.
func (m *Module) logs(c *module.Call) (any, error) {
	p := c.Params.(*api.StateLogsParams)
	if p.Tail < 0 || p.Tail > MaxLogLines || p.Since < 0 {
		return nil, fault.New(fault.Invalid, "tail is 0 to %d lines, since a unix time", MaxLogLines)
	}
	s, b, err := m.registered(c.Ctx, p.Service)
	if err != nil {
		return nil, err
	}
	tail := p.Tail
	if tail == 0 {
		tail = DefaultLogLines
	}
	ch, err := b.Logs(c.Ctx, module.BackendRef(s.Ref), spi.LogQuery{Tail: tail, Since: p.Since, Cursor: p.Cursor, MaxBytes: MaxLogBytes})
	if err != nil {
		return nil, err
	}
	out := api.LogsResult{Lines: make([]api.LogLine, 0, len(ch.Lines)), Cursor: ch.Cursor, Cut: ch.Cut}
	for _, l := range ch.Lines {
		out.Lines = append(out.Lines, api.LogLine{At: l.At, Text: redact.Line(l.Text)})
	}
	return out, nil
}

// stats samples a registered service's resources.
func (m *Module) stats(c *module.Call) (any, error) {
	p := c.Params.(*api.StateStatsParams)
	s, b, err := m.registered(c.Ctx, p.Service)
	if err != nil {
		return nil, err
	}
	st, ok := b.(spi.Stats)
	if !ok {
		return nil, fault.New(fault.Unsupported, "the %s runtime takes no resource samples", s.Ref.Kind)
	}
	x, err := st.Stats(c.Ctx, module.BackendRef(s.Ref))
	if err != nil {
		return nil, err
	}
	return api.Sample{CPUNanos: x.CPUNanos, MemBytes: x.MemBytes, MemLimit: x.MemLimit, Pids: x.Pids, IORead: x.IORead, IOWrite: x.IOWrite,
		NetRx: x.NetRx, NetTx: x.NetTx, At: x.At}, nil
}

// candidates lists every runtime's objects (registered ones too: the
// CTL service filters by its records).
func (m *Module) candidates(c *module.Call) (any, error) {
	res := api.CandidatesResult{Candidates: []api.Candidate{}}
	for _, b := range m.Backends.All() {
		cs, err := b.Discover(c.Ctx)
		if err != nil {
			return nil, err
		}
		for _, x := range cs {
			ref := api.RuntimeRef{Kind: string(x.Ref.Kind)}
			if x.Ref.Systemd != nil {
				ref.Systemd = &api.SystemdRef{Unit: x.Ref.Systemd.Unit}
			}
			res.Candidates = append(res.Candidates, api.Candidate{Source: x.Source, Ref: ref, Summary: x.Summary, Blocked: x.Blocked})
		}
	}
	return res, nil
}

// Probe asks every runtime for its availability and reports whether it
// changed since the last probe (the first probe is no change).
func (m *Module) Probe(ctx context.Context) bool {
	now := map[string]api.RuntimeStatus{}
	for _, b := range m.Backends.All() {
		st := b.Probe(ctx)
		now[string(st.Kind)] = api.RuntimeStatus{State: st.State, Version: st.Version, Endpoint: st.Endpoint, Reason: st.Reason}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := m.runtimes != nil && !maps.Equal(m.runtimes, now)
	m.runtimes = now
	return changed
}

// Runtimes is the last probe (probing first if there was none).
func (m *Module) Runtimes(ctx context.Context) map[string]api.RuntimeStatus {
	m.mu.Lock()
	rt := m.runtimes
	m.mu.Unlock()
	if rt == nil {
		m.Probe(ctx)
		m.mu.Lock()
		rt = m.runtimes
		m.mu.Unlock()
	}
	return maps.Clone(rt)
}

// Run probes the runtimes every period until ctx ends and publishes
// host.runtime_changed when their availability changed.
func (m *Module) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if m.Probe(ctx) {
			data, _ := json.Marshal(m.Runtimes(ctx))
			m.Env.Events.Publish(ctx, api.EventHostRuntimeChanged, "runtimes", string(data))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Module) host(c *module.Call) (any, error) {
	h := m.Host
	units := map[string]string{}
	for k, v := range h.Units {
		if v != "" {
			units[k] = v
		}
	}
	return api.StateHostResult{Root: h.Root, OpsUser: h.OpsUser, OpsGroup: h.OpsGroup, CredExec: h.CredExec, Backups: h.Backups, State: h.State, KeyMode: m.Creds.KeyMode(), Units: units,
		PlacementRoot: h.PlacementRoot, Runtimes: m.Runtimes(c.Ctx)}, nil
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
