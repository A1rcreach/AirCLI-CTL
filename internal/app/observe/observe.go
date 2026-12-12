// Package observe answers state.service: what the machine reports for the
// services the daemon has put on it (installed or registered) — unit
// state, the unit's configured identity and ExecStart, the main process's
// identity, drop-ins and the artifact digest — plus the host's listening
// sockets and running containers. It returns machine facts only, never a
// business expectation (desired state, policy, monitored ports): the CTL
// service compares them with its own records (T-06). It stays when the
// service records move to the CTL service: it then reads the daemon's own
// service registrations instead of the catalog.
package observe

import (
	"context"
	"slices"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

var Contract = module.Contract{Module: "observe", Requires: []module.Name{"service.catalog"}}

// Catalog lists the services the daemon put on the machine.
type Catalog interface {
	Records(ctx context.Context) ([]svc.Record, map[string][]string, error)
}

type Module struct {
	Catalog    Catalog
	Backends   port.Backends
	Procs      port.Processes
	Containers port.Containers
}

func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpStateService, Class: access.LinkOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.state},
	}
}

// onMachine: installed managed/adopted services and registrations; a
// prepared record has nothing on the machine yet.
func onMachine(r svc.Record) bool { return r.Origin == svc.OriginRegistered || r.Installed }

func (m *Module) state(c *module.Call) (any, error) {
	p := c.Params.(*api.StateServiceParams)
	for _, n := range p.Names {
		if err := validate.ServiceName(n); err != nil {
			return nil, err
		}
	}
	recs, _, err := m.Catalog.Records(c.Ctx)
	if err != nil {
		return nil, err
	}
	res := api.StateServiceResult{Services: []api.ServiceObservation{}, Listeners: []api.ListenerFact{}, Containers: map[string]bool{}}
	found := map[string]bool{}
	for _, r := range recs {
		if !onMachine(r) || (len(p.Names) > 0 && !slices.Contains(p.Names, r.Name())) {
			continue
		}
		found[r.Name()] = true
		res.Services = append(res.Services, m.observe(c.Ctx, r.Spec))
	}
	for _, n := range p.Names {
		if !found[n] {
			return nil, fault.New(fault.NotFound, "service %s is not on the machine", n)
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
func (m *Module) observe(ctx context.Context, s svc.Spec) api.ServiceObservation {
	o := api.ServiceObservation{Name: s.Name, Backend: string(s.Backend), Unit: s.Unit.Name}
	b, err := m.Backends.For(s.Backend)
	if err != nil {
		o.Error = err.Error()
		return o
	}
	ob, err := b.Observe(ctx, s)
	if err != nil {
		o.Error = err.Error()
		return o
	}
	o.Present, o.LoadState, o.ActiveState, o.SubState, o.UnitFileState = ob.Present, ob.LoadState, ob.ActiveState, ob.SubState, ob.UnitFileState
	o.ArtifactDigest, o.DropIns, o.ExecStart = ob.ArtifactDigest, ob.DropIns, ob.ExecStart
	o.User, o.Group, o.MainPID = ob.User, ob.Group, ob.MainPID
	if ob.MainPID > 0 && m.Procs != nil {
		if pi, err := m.Procs.Process(ob.MainPID); err == nil {
			o.Process = &api.ProcessFact{PID: pi.PID, UID: pi.UID, GID: pi.GID, Unit: pi.Unit}
		}
	}
	return o
}
