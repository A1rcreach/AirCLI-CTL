// Package observe answers the control service's machine reads over the link:
// state.service (what each registered service's runtime reports: its
// phase, the runtime's native view, what can be done with it now, the
// main process's identity and the artifact digest, plus the host's
// listening sockets), state.units (any unit by name), state.logs (a
// service's logs by cursor, redacted), state.stats (a resource sample),
// state.candidates (what could be adopted: runtime objects and process
// trees), state.object (one runtime object by its reference, recorded or
// not), state.process (one process an adoption would take over),
// state.host (the host agent's fixed layout), state.roots (the service
// roots as configured now), state.runtimes (the runtimes' availability),
// state.docker.inventory (the
// Docker engine's images, networks and volumes) and state.accounts
// (passwd and group). Machine facts only, never a business expectation:
// the control service compares them with its own records. It also probes the
// runtimes and follows their change feeds (Run, Watch).
package observe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

var Contract = module.Contract{Module: "observe", Requires: []module.Name{"service.registry", "layout.roots"}, Emits: []string{"host", "runtime"}}

// ProbeEvery is how often the runtimes' availability is probed.
const ProbeEvery = time.Minute

// Log bounds: one answer carries at most MaxLogLines lines and
// MaxLogBytes of text; without a tail DefaultLogLines are read.
const (
	MaxLogLines     = 2000
	MaxLogBytes     = 1 << 20
	DefaultLogLines = 100
)

// Registry lists the host agent's service registrations.
type Registry interface {
	All(ctx context.Context) ([]machine.Service, error)
}

// Host is the machine layout state.host reports.
type Host struct {
	Root, OpsUser, OpsGroup, CredExec string
	// ServiceBackups is the directory service archives are published
	// under (<dir>/<service>/<archive>).
	ServiceBackups string
	// Keys is the directory of generated key pairs (one subdirectory per user).
	Keys string
	// ServiceSecrets is the directory of the service secret files
	// (secretref.VersionPath).
	ServiceSecrets string
	// Units are the units of airctl's own services by name.
	Units map[string]string
	// PlacementRoot is where system.cert.place writes ("" when not
	// configured).
	PlacementRoot string
}

type Module struct {
	Env module.Env
	// Root is the managed root: a service's directory lies below it.
	Root      string
	Registry  Registry
	Backends  spi.Backends
	Units     spi.UnitObserver
	Procs     spi.Processes
	Directory spi.Directory
	Sudo      spi.SudoObserver
	Dropped   spi.Dropped
	Files     spi.Files
	Creds     spi.Creds
	Host      Host
	// Roots are the service roots (state.roots answers them).
	Roots      port.RootCatalog
	Metrics    spi.HostMetricsSampler
	ProcessTop spi.HostProcessTop

	mu       sync.Mutex
	runtimes map[string]api.RuntimeStatus // the last probe (nil before the first)
	fanout   metricsFanout
}

func (m *Module) Ops() []module.OpDef {
	link, r, w, sys := access.OpMeta{Mode: access.ModeInternal}, module.Read, module.Local, module.SystemResource
	return []module.OpDef{
		{Op: api.OpStateService, Meta: link, Effect: r, Resource: sys, Handler: m.state},
		{Op: api.OpStateUnits, Meta: link, Effect: r, Resource: sys, Handler: m.units},
		{Op: api.OpStateLogs, Meta: link, Effect: r, Resource: sys, Handler: m.logs},
		{Op: api.OpStateStats, Meta: link, Effect: r, Resource: sys, Handler: m.stats},
		{Op: api.OpStateCollect, Meta: link, Effect: r, Resource: sys, Handler: m.collect},
		{Op: api.OpStateCandidates, Meta: link, Effect: r, Resource: sys, Handler: m.candidates},
		{Op: api.OpStateObject, Meta: link, Effect: r, Resource: sys, Handler: m.object},
		{Op: api.OpStateProcess, Meta: link, Effect: r, Resource: sys, Handler: m.process},
		{Op: api.OpStateExt, Meta: link, Effect: r, Resource: sys, Handler: m.ext},
		{Op: api.OpSessionExec, Meta: link, Effect: r, Resource: sys, Handler: m.exec},
		{Op: api.OpStateHost, Meta: link, Effect: r, Resource: sys, Handler: m.host},
		{Op: api.OpStateHostTelemetry, Meta: link, Effect: r, Resource: sys, Handler: m.hostTelemetry},
		{Op: api.OpStateHostTop, Meta: link, Effect: r, Resource: sys, Handler: m.hostTop},
		{Op: api.OpStateRoots, Meta: link, Effect: r, Resource: sys, Handler: m.roots},
		{Op: api.OpStateRuntimes, Meta: link, Effect: r, Resource: sys, Handler: m.runtimesNow},
		{Op: api.OpStateDockerInventory, Meta: link, Effect: r, Resource: sys, Handler: m.dockerInventory},
		{Op: api.OpStateAccounts, Meta: link, Effect: r, Resource: sys, Handler: m.accounts},
		{Op: api.OpStateAuthKeys, Meta: link, Effect: r, Resource: sys, Handler: m.authKeys},
		{Op: api.OpStateBackupRead, Meta: link, Effect: r, Resource: sys, Handler: m.backupRead},
		{Op: api.OpStateBackupStage, Meta: link, Effect: w, Resource: sys, Handler: m.backupStage},
		{Op: api.OpStateBackupStageChunk, Meta: link, Effect: w, Resource: sys, Handler: m.backupStageChunk},
		{Op: api.OpStateBackupRemove, Meta: link, Effect: w, Resource: sys, Handler: m.backupRemove},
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
	res := api.StateServiceResult{Services: []api.ServiceObservation{}, Listeners: []api.ListenerFact{}}
	hostListeners, err := m.Procs.Listeners()
	if err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.observe.read_listening_sockets_v", map[string]string{"value": fmt.Sprint(err)}, "read listening sockets: %v", err)
	}
	for _, l := range hostListeners {
		res.Listeners = append(res.Listeners, api.ListenerFact{Port: l.Port, PID: l.PID, UID: l.UID, Unit: l.Unit})
	}
	found := map[string]bool{}
	for _, s := range regs {
		if len(p.Names) > 0 && !slices.Contains(p.Names, s.Name) {
			continue
		}
		found[s.Name] = true
		res.Services = append(res.Services, m.observe(c.Ctx, s, p.Artifacts, hostListeners))
	}
	for _, n := range p.Names {
		if !found[n] {
			return nil, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "service", "name": fmt.Sprint(n)}, "service %s is not registered", n)
		}
	}
	sort.Slice(res.Services, func(i, j int) bool { return res.Services[i].Name < res.Services[j].Name })
	return res, nil
}

// observe asks the service's backend; a failure is the phase unknown
// with the error as reason.
func (m *Module) observe(ctx context.Context, s machine.Service, artifact bool, listeners []spi.Listener) api.ServiceObservation {
	o := api.ServiceObservation{Name: s.Name, Runtime: s.Ref.Kind, Ref: module.WireRef(s.Ref), Phase: string(machine.PhaseUnknown), RunUID: -1, RunGID: -1,
		Capabilities: api.Capabilities{Ops: map[string]api.Support{}, Read: map[string]api.Support{}, Ext: map[string]api.Support{}, Panels: []string{}}}
	if s.RunUser != "" && m.Directory != nil {
		if u, err := m.Directory.User(s.RunUser); err == nil {
			o.RunUID = int64(u.UID)
		}
		if g, err := m.Directory.Group(s.RunGroup); err == nil {
			o.RunGID = int64(g.GID)
		}
	}
	fail := func(err error) api.ServiceObservation {
		t := faultText(err)
		o.Reason, o.Error = t, t
		return o
	}
	b, err := m.Backends.For(spi.RuntimeKind(s.Ref.Kind))
	if err != nil {
		return fail(err)
	}
	ref := module.BackendRef(s.Ref)
	ob, v, err := look(ctx, b, ref)
	if err != nil {
		return fail(err)
	}
	o.Present, o.RunUser, o.Replaced = v.Present, ob.RunUser, v.Replaced
	o.Native, o.Phase, o.Reason, o.Capabilities = v.Native, v.Phase, v.Reason, v.Capabilities
	if pr, ok := b.(spi.PortReporter); ok {
		o.ListeningPorts = pr.ObservedPorts(ref, ob, listeners)
	}
	if n := ob.Native.Systemd; n != nil && n.MainPID > 0 && m.Procs != nil {
		if pi, err := m.Procs.Process(n.MainPID); err == nil {
			o.Process = &api.ProcessFact{PID: pi.PID, UID: pi.UID, GID: pi.GID, Unit: pi.Unit}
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

// look observes one object through its backend: its phase, the native
// view and what can be done with it now (an action the backend offers
// but the phase does not allow is refused with the phase as reason).
func look(ctx context.Context, b spi.Backend, ref spi.Ref) (spi.Observation, api.StateObjectResult, error) {
	ob, err := b.Observe(ctx, ref)
	if err != nil {
		return ob, api.StateObjectResult{}, err
	}
	ph, why := module.Phase(ob)
	v := api.StateObjectResult{Phase: string(ph), Reason: reasonText(why), Present: ob.Present, Replaced: ob.Replaced, Native: wireNative(ob.Native),
		Capabilities: wireCapabilities(ref.Kind, b.Describe(ctx, ref, ob))}
	for a, s := range v.Capabilities.Ops {
		if s.OK && !ph.Allows(a) {
			v.Capabilities.Ops[a] = api.Support{Reason: api.Detail("err.detail.service.not_while_phase", "phase", v.Phase)}
		}
	}
	return ob, v, nil
}

// object observes one runtime object by its reference (state.object).
func (m *Module) object(c *module.Call) (any, error) {
	r := module.DomainRef(c.Params.(*api.StateObjectParams).Ref)
	if err := r.Check(); err != nil {
		return nil, err
	}
	b, err := m.Backends.For(spi.RuntimeKind(r.Kind))
	if err != nil {
		return nil, err
	}
	_, v, err := look(c.Ctx, b, module.BackendRef(r))
	return v, err
}

// wireNative is a runtime's own report on the wire.
func wireNative(n spi.Native) api.ServiceNative {
	var out api.ServiceNative
	if s := n.Systemd; s != nil {
		out.Systemd = &api.SystemdNative{LoadState: s.LoadState, LoadError: s.LoadError, ActiveState: s.ActiveState, SubState: s.SubState,
			UnitFileState: s.UnitFileState, FragmentPath: s.FragmentPath, DropIns: s.DropIns, ExecStart: s.ExecStart, User: s.User, Group: s.Group,
			WorkingDir: s.WorkingDir, MainPID: s.MainPID, NRestarts: s.NRestarts, ExecMainStatus: s.ExecMainStatus, CanReload: s.CanReload}
	}
	if d := n.Docker; d != nil {
		w := &api.DockerNative{ID: d.ID, Name: d.Name, Status: d.Status, Health: d.Health, ExitCode: d.ExitCode, OOMKilled: d.OOMKilled,
			RestartCount: d.RestartCount, Restart: d.Restart, Image: d.Image, ImageID: d.ImageID, StartedAt: d.StartedAt,
			Ports: []api.DockerPort{}, Mounts: []api.DockerMount{}, Networks: d.Networks, Labels: d.Labels}
		for _, p := range d.Ports {
			w.Ports = append(w.Ports, api.DockerPort{ContainerPort: p.ContainerPort, Proto: p.Proto, HostIP: p.HostIP, HostPort: p.HostPort})
		}
		w.Mounts = mounts(d.Mounts)
		out.Docker = w
	}
	if c := n.Compose; c != nil {
		w := &api.ComposeNative{Project: c.Project, WorkingDir: c.WorkingDir, ConfigFiles: c.ConfigFiles, Members: []api.ComposeMember{}}
		for _, m := range c.Members {
			cm := api.ComposeMember{Service: m.Component, Name: m.Name, ID: m.ID, Status: m.Status, Health: m.Health,
				ExitCode: m.ExitCode, RestartCount: m.RestartCount, Image: m.Image, ConfigHash: m.ConfigHash, Ports: []api.DockerPort{}, Mounts: mounts(m.Mounts)}
			for _, p := range m.Ports {
				cm.Ports = append(cm.Ports, api.DockerPort{ContainerPort: p.ContainerPort, Proto: p.Proto, HostIP: p.HostIP, HostPort: p.HostPort})
			}
			w.Members = append(w.Members, cm)
		}
		out.Compose = w
	}
	if k := n.Kube; k != nil {
		w := &api.KubeNative{UID: k.UID, Namespace: k.Namespace, Kind: k.Kind, Name: k.Name, Replicas: k.Replicas, Ready: k.Ready, Updated: k.Updated,
			Available: k.Available, Generation: k.Generation, ObservedGeneration: k.ObservedGeneration, Images: append([]string{}, k.Images...), Selector: k.Selector,
			Pods: []api.KubePod{}, HPA: k.HPA, ManagedBy: k.ManagedBy, Helm: k.Helm, Labels: k.Labels, HostPaths: append([]string{}, k.HostPaths...)}
		for _, p := range k.Pods {
			w.Pods = append(w.Pods, api.KubePod{Name: p.Name, Phase: p.Phase, Node: p.Node, IP: p.IP, Ready: p.Ready, Restarts: p.Restarts,
				Waiting: p.Waiting, StartedAt: p.StartedAt})
		}
		out.Kube = w
	}
	return out
}

// wireCapabilities is a backend's capability descriptor on the wire,
// with the panels of its runtime.
func wireCapabilities(kind spi.RuntimeKind, c spi.Capabilities) api.Capabilities {
	out := api.Capabilities{Ops: map[string]api.Support{}, Read: map[string]api.Support{}, Ext: map[string]api.Support{}, Panels: api.RuntimePanels(string(kind))}
	for k, s := range c.Ext {
		out.Ext[k] = api.Support{OK: s.OK, Reason: spiText(s.Reason)}
	}
	for a, s := range c.Ops {
		out.Ops[string(a)] = api.Support{OK: s.OK, Reason: spiText(s.Reason)}
	}
	for k, s := range c.Read {
		out.Read[k] = api.Support{OK: s.OK, Reason: spiText(s.Reason)}
	}
	return out
}

// units reads units by name.
func (m *Module) units(c *module.Call) (any, error) {
	p := c.Params.(*api.StateUnitsParams)
	res := api.StateUnitsResult{Units: []api.UnitFact{}}
	if len(p.Units) > 64 {
		return nil, fault.User(fault.Invalid, "err.detail.service.at_most_64_units", nil, "at most 64 units")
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
		return machine.Service{}, nil, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "service", "name": fmt.Sprint(name)}, "service %s is not registered", name)
	}
	b, err := m.Backends.For(spi.RuntimeKind(regs[i].Ref.Kind))
	return regs[i], b, err
}

// logs reads a registered service's logs by cursor, redacted.
func (m *Module) logs(c *module.Call) (any, error) {
	p := c.Params.(*api.StateLogsParams)
	if p.Tail < 0 || p.Tail > MaxLogLines || p.Since < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.service.tail_0_lines_since_unix_time", map[string]string{"value": fmt.Sprint(MaxLogLines)}, "tail is 0 to %d lines, since a unix time", MaxLogLines)
	}
	s, b, err := m.registered(c.Ctx, p.Service)
	if err != nil {
		return nil, err
	}
	tail := p.Tail
	if tail == 0 {
		tail = DefaultLogLines
	}
	ch, err := b.Logs(c.Ctx, module.BackendRef(s.Ref), spi.LogQuery{Tail: tail, Since: p.Since, Cursor: p.Cursor, MaxLines: MaxLogLines, MaxBytes: MaxLogBytes})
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
		return nil, fault.User(fault.Unsupported, "err.detail.service.runtime_takes_resource_samples", map[string]string{"value": fmt.Sprint(s.Ref.Kind)}, "the %s runtime takes no resource samples", s.Ref.Kind)
	}
	x, err := st.Stats(c.Ctx, module.BackendRef(s.Ref))
	if err != nil {
		return nil, err
	}
	return sampleOf(x), nil
}

func sampleOf(x spi.Sample) api.Sample {
	return api.Sample{CPUNanos: x.CPUNanos, MemBytes: x.MemBytes, MemLimit: x.MemLimit, Pids: x.Pids, IORead: x.IORead, IOWrite: x.IOWrite,
		NetRx: x.NetRx, NetTx: x.NetTx, CPURate: x.CPURate, At: x.At}
}

// collect reads registered services through the collection layer
// (module.Collect: each runtime's backend reads its own object) and,
// when asked, samples their resources. One service that cannot be read
// is an item with its error, never the whole answer.
func (m *Module) collect(c *module.Call) (any, error) {
	p := c.Params.(*api.StateCollectParams)
	if len(p.Services) > api.MaxCollect {
		return nil, fault.User(fault.Invalid, "err.detail.service.at_most_services_per_collection", map[string]string{"most": fmt.Sprint(api.MaxCollect)}, "at most %d services per collection", api.MaxCollect)
	}
	res := api.StateCollectResult{Items: make([]api.Collected, 0, len(p.Services))}
	for _, name := range p.Services {
		it := api.Collected{Service: name}
		if err := m.collectOne(c.Ctx, name, p.Sample, &it); err != nil {
			it.Error = faultText(err)
		}
		res.Items = append(res.Items, it)
	}
	return res, nil
}

func (m *Module) collectOne(ctx context.Context, name string, sample bool, it *api.Collected) error {
	s, b, err := m.registered(ctx, name)
	if err != nil {
		return err
	}
	col, err := module.Collect(ctx, m.Backends, s.Ref)
	if err != nil {
		return err
	}
	v := col.Vitals
	it.Present, it.State, it.Restarts, it.PID, it.Running, it.Desired = col.Observation.Present, v.State, v.Restarts, v.PID, v.Running, v.Desired
	if st, ok := b.(spi.Stats); ok && sample && it.Present {
		x, err := st.Stats(ctx, module.BackendRef(s.Ref))
		if err != nil {
			return err
		}
		smp := sampleOf(x)
		it.Sample = &smp
	}
	return nil
}

// candidates lists every runtime's objects (registered ones too: the
// control service filters by its records), and per runtime whether its
// listing succeeded: only a listed runtime proves an object gone (a
// runtime that is down or failed to list hides nothing).
func (m *Module) candidates(c *module.Call) (any, error) {
	res := api.CandidatesResult{Candidates: []api.Candidate{}, Runtimes: []api.CandidateRuntime{}}
	for _, b := range m.Backends.All() {
		rt := api.CandidateRuntime{Kind: string(b.Kind())}
		if st := b.Probe(c.Ctx); st.State != spi.RuntimeReady {
			rt.Error = spiText(st.Reason)
			if rt.Error.Key == "" {
				rt.Error = api.Detail("err.detail.service.candidate_runtime", "runtime", string(b.Kind()), "state", st.State)
			}
			res.Runtimes = append(res.Runtimes, rt)
			continue
		}
		cs, err := b.Discover(c.Ctx)
		if err != nil {
			rt.Error = faultText(err)
			if rt.Error.Key == "err.detail.service.observe_failed" {
				rt.Error = api.Detail("err.detail.service.candidate_list_failed", "runtime", string(b.Kind()))
			}
			res.Runtimes = append(res.Runtimes, rt)
			continue
		}
		rt.Listed = true
		res.Runtimes = append(res.Runtimes, rt)
		for _, x := range cs {
			res.Candidates = append(res.Candidates, api.Candidate{Source: x.Source, Ref: module.SPIWireRef(x.Ref), Summary: catalogText(x.Summary, x.SummaryArgs),
				Blocked: catalogText(x.Blocked, x.BlockedArgs), Observed: catalogText(x.Observed, x.ObservedArgs), Docker: dockerCandidate(x.Docker)})
		}
	}
	ps, err := m.processCandidates()
	if err != nil {
		return nil, err
	}
	res.Candidates = append(res.Candidates, ps...)
	return res, nil
}

// Probe asks every runtime for its availability and reports whether it
// changed since the last probe (the first probe is no change).
func (m *Module) Probe(ctx context.Context) bool {
	now := map[string]api.RuntimeStatus{}
	for _, b := range m.Backends.All() {
		st := b.Probe(ctx)
		uns := map[string]api.Text{}
		for k, v := range st.Unsupported {
			uns[k] = spiText(v)
		}
		now[string(st.Kind)] = api.RuntimeStatus{State: st.State, Version: st.Version, Endpoint: st.Endpoint, Reason: spiText(st.Reason),
			Flavor: st.Flavor, Unsupported: uns}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := m.runtimes != nil && !maps.EqualFunc(m.runtimes, now, func(a, b api.RuntimeStatus) bool {
		return a.State == b.State && a.Version == b.Version && a.Endpoint == b.Endpoint && a.Reason.Key == b.Reason.Key && maps.Equal(a.Reason.Args, b.Reason.Args) && a.Flavor == b.Flavor &&
			maps.EqualFunc(a.Unsupported, b.Unsupported, func(x, y api.Text) bool { return x.Key == y.Key && maps.Equal(x.Args, y.Args) })
	})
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
		m.reprobe(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// dockerInventory lists the Docker engine's images, networks and
// volumes; the engine must be ready.
func (m *Module) dockerInventory(c *module.Call) (any, error) {
	b, err := m.Backends.For(spi.RuntimeDocker)
	if err != nil {
		return nil, err
	}
	inv, ok := b.(spi.DockerInventory)
	if !ok {
		return nil, fault.User(fault.Unsupported, "err.detail.service.docker_runtime_keeps_inventory", nil, "the docker runtime keeps no inventory")
	}
	if st := b.Probe(c.Ctx); st.State != spi.RuntimeReady {
		return nil, refuseText(st.Reason, "docker is %s: %s", st.State, st.Reason.Key)
	}
	is, err := inv.Images(c.Ctx)
	if err != nil {
		return nil, err
	}
	ns, err := inv.Networks(c.Ctx)
	if err != nil {
		return nil, err
	}
	vs, err := inv.Volumes(c.Ctx)
	if err != nil {
		return nil, err
	}
	out := api.DockerInventory{Images: make([]api.DockerImage, 0, len(is)), Networks: make([]api.DockerNetwork, 0, len(ns)), Volumes: make([]api.DockerVolume, 0, len(vs))}
	for _, x := range is {
		out.Images = append(out.Images, api.DockerImage{ID: x.ID, Tags: x.Tags, Size: x.Size, Created: x.Created})
	}
	for _, x := range ns {
		n := api.DockerNetwork{ID: x.ID, Name: x.Name, Driver: x.Driver, Scope: x.Scope, Internal: x.Internal, Builtin: x.Builtin, CreatedAt: x.Created,
			Labels: nonNil(x.Labels), Options: nonNil(x.Options), Subnets: make([]api.DockerSubnet, 0, len(x.Subnets)), Users: nonNilList(x.Users)}
		for _, s := range x.Subnets {
			n.Subnets = append(n.Subnets, api.DockerSubnet{Subnet: s.Subnet, Gateway: s.Router})
		}
		out.Networks = append(out.Networks, n)
	}
	for _, x := range vs {
		out.Volumes = append(out.Volumes, api.DockerVolume{Name: x.Name, Driver: x.Driver, Scope: x.Scope, Mountpoint: x.Mountpoint, CreatedAt: x.Created,
			Labels: nonNil(x.Labels), Options: nonNil(x.Options), Users: nonNilList(x.Users)})
	}
	return out, nil
}

// nonNil and nonNilList make an absent map or list an empty one (the
// contract's fields are never null).
func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func nonNilList(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

func (m *Module) host(c *module.Call) (any, error) {
	h := m.Host
	units := map[string]string{}
	for k, v := range h.Units {
		if v != "" {
			units[k] = v
		}
	}
	return api.StateHostResult{Root: h.Root, OpsUser: h.OpsUser, OpsGroup: h.OpsGroup, CredExec: h.CredExec, ServiceBackups: h.ServiceBackups, ServiceSecrets: h.ServiceSecrets, KeyMode: m.Creds.KeyMode(), Units: units,
		PlacementRoot: h.PlacementRoot}, nil
}

// roots answers the service roots as the catalog holds them now
// (state.roots: read per use, never kept by the reader).
func (m *Module) roots(c *module.Call) (any, error) {
	roots, err := m.Roots.Catalog(c.Ctx)
	if err != nil {
		return nil, err
	}
	return api.StateRootsResult{Roots: module.WireRoots(roots)}, nil
}

// runtimesNow probes now (publishing host.runtime_changed on a change) and
// answers the result.
func (m *Module) runtimesNow(c *module.Call) (any, error) {
	m.reprobe(c.Ctx)
	return api.RuntimeListResult{Runtimes: m.Runtimes(c.Ctx)}, nil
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
		fact := api.HostUserFact{Name: u.Name, UID: u.UID, GID: u.GID, Home: u.Home, Shell: u.Shell}
		if m.Sudo != nil {
			if in, err := m.Sudo.InSudoGroup(u.Name); err == nil {
				fact.SudoGroup = in
			}
			if has, err := m.Sudo.HasSudoers(u.Name); err == nil {
				fact.Sudoers = has
			}
		}
		res.Users = append(res.Users, fact)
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

// reprobe probes now and publishes host.runtime_changed on a change.
func (m *Module) reprobe(ctx context.Context) {
	if m.Probe(ctx) {
		data, _ := json.Marshal(m.Runtimes(ctx))
		m.Env.Events.Publish(ctx, api.EventHostRuntimeChanged, "runtimes", string(data))
	}
}

// Watch backoff: a lost or refused feed is subscribed again after
// WatchRetry, doubling up to WatchRetryMax.
var (
	WatchRetry    = time.Second
	WatchRetryMax = time.Minute
)

// Watch follows every runtime's change feed until ctx ends; see follow.
func (m *Module) Watch(ctx context.Context) {
	for _, b := range m.Backends.All() {
		if w, ok := b.(spi.Watcher); ok {
			go m.follow(ctx, b.Kind(), w)
		}
	}
}

// follow subscribes to one feed, again with backoff when it ends or is
// refused. A change of a registered service's object publishes
// runtime.object_changed (subject the service); a change of the runtime
// itself probes again; every subscription publishes it once with the
// runtime as subject (what changed while the feed was down is caught up
// by a full pass). Changes are cues only: the state stays the
// observation's.
func (m *Module) follow(ctx context.Context, kind spi.RuntimeKind, w spi.Watcher) {
	wait := WatchRetry
	for ctx.Err() == nil {
		ch, err := w.Watch(ctx)
		if err == nil {
			wait = WatchRetry
			m.reprobe(ctx)
			m.Env.Events.Publish(ctx, api.EventRuntimeObjectChanged, string(kind), "resubscribed")
			for ref := range ch {
				if ref.Docker == nil {
					m.reprobe(ctx)
					continue
				}
				if name, ok := m.owner(ctx, ref); ok {
					m.Env.Events.Publish(ctx, api.EventRuntimeObjectChanged, name, string(kind))
				}
			}
			m.reprobe(ctx)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		wait = min(wait*2, WatchRetryMax)
	}
}

// owner is the registered service of a changed container (by its ID)
// or workload (by its UID).
func (m *Module) owner(ctx context.Context, ref spi.Ref) (string, bool) {
	regs, err := m.Registry.All(ctx)
	if err != nil {
		return "", false
	}
	for _, s := range regs {
		if s.Ref.Docker != nil && ref.Docker != nil && s.Ref.Docker.ID == ref.Docker.ID {
			return s.Name, true
		}
	}
	return "", false
}

// mounts are a container's mounts on the wire (never null).
func mounts(ms []spi.DockerMount) []api.DockerMount {
	out := make([]api.DockerMount, 0, len(ms))
	for _, x := range ms {
		out = append(out, api.DockerMount{Type: x.Type, Source: x.Source, Destination: x.Destination, RW: x.RW})
	}
	return out
}

// catalogText turns a host catalog key and its args into wire text.
func catalogText(key string, args map[string]string) api.Text {
	if key == "" {
		return api.Text{}
	}
	return api.Text{Key: key, Args: args}
}

func spiText(t spi.Text) api.Text {
	return catalogText(t.Key, t.Args)
}

func refuseText(t spi.Text, format string, a ...any) error {
	if t.Key == "" {
		return fault.User(fault.Unsupported, "err.detail.unsupported", nil, format, a...)
	}
	return fault.User(fault.Unsupported, t.Key, t.Args, format, a...)
}

func faultText(err error) api.Text {
	if key, args, ok := fault.UserText(err); ok {
		return catalogText(key, args)
	}
	return api.Detail("err.detail.service.observe_failed")
}
