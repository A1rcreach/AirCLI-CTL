// Package runtimes is the control service's runtime module: which service
// runtimes the machine has and how available each is (runtime.list),
// starting an installed but stopped engine through a plan
// (runtime.start), and the Docker engine's inventory beside containers
// (runtime.docker.inventory), and the runtime-scope extensions of the
// operation contract (runtime.ext.<runtime>.<name>, ext.go). The host agent owns the facts (state.host,
// state.docker.inventory) and the action (plan step runtime.start).
package runtimes

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

// Machine reads what the host agent has.
type Machine interface {
	Runtimes(ctx context.Context) (api.RuntimeListResult, error)
	DockerInventory(ctx context.Context) (api.DockerInventory, error)
}

// Plans sends the request's plan (control/app/machine.Planner).
type Plans interface {
	Apply(c *module.Call, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error)
}

// Events publishes business events after a change committed.
type Events = module.EventPublisher

// Module is the runtime module of the control plane.
type Module struct {
	Machine Machine
	Ext     Extensions
	Secrets port.UnitOfWork[port.SecretRepo]
	Planner Plans
	Events  Events
}

// Name is the module name.
func (m *Module) Name() string { return "runtime" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	sys := module.SystemResource
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	return append([]module.OpDef{
		module.Typed(module.OpDef{Op: api.OpRuntimeList, Meta: auth, Effect: module.Read, Resource: sys}, m.list),
		module.Typed(module.OpDef{Op: api.OpRuntimeStart, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sys}, m.start),
		module.Typed(module.OpDef{Op: api.OpRuntimeDockerInventory, Meta: auth, Effect: module.Read, Resource: sys}, m.dockerInventory),
	}, m.extOps()...)
}

func (m *Module) list(c module.TypedCall[api.Empty]) (any, error) { return m.Machine.Runtimes(c.Ctx) }

// start starts a stopped runtime: only "stopped" can be started (ready
// has nothing to do, not_installed and unreachable are not airctl's to
// fix).
func (m *Module) start(c module.TypedCall[api.RuntimeStartParams]) (any, error) {
	p := c.Params
	rs, err := m.Machine.Runtimes(c.Ctx)
	if err != nil {
		return nil, err
	}
	st, ok := rs.Runtimes[p.Runtime]
	if !ok {
		return nil, api.ErrorText(api.CodeNotFound, api.Detail("err.detail.runtime.missing", "runtime", fmt.Sprint(p.Runtime)), fmt.Sprintf("runtime %q: the host agent has no such runtime", p.Runtime))
	}
	if st.State != "stopped" {
		return nil, api.ErrorText(api.CodeConflict, api.Detail("err.detail.runtime.not_stopped", "runtime", fmt.Sprint(p.Runtime), "state", fmt.Sprint(st.State)), fmt.Sprintf("runtime %s is %s%s: only a stopped runtime can be started", p.Runtime, st.State, reason(st)))
	}
	ps, err := m.Planner.Apply(c.Call, "runtime:"+p.Runtime, 0, api.Step{Intent: api.IntentRuntimeStart, Target: p.Runtime})
	if err != nil {
		return nil, err
	}
	if m.Events != nil {
		m.Events.Publish(c.Ctx, api.EventRuntimeStarted, p.Runtime, "")
	}
	return api.OpResult{OpID: ps.OpID, Text: api.Result("result.runtime.started", "runtime", p.Runtime)}, nil
}

func reason(st api.RuntimeStatus) string {
	if st.Reason.Key == "" {
		return ""
	}
	return fmt.Sprintf(" (%s)", st.Reason.Key)
}

func (m *Module) dockerInventory(c module.TypedCall[api.Empty]) (any, error) {
	if err := m.requireHostCapabilityReady(c.Ctx, runtimes.Docker); err != nil {
		return nil, err
	}
	return m.Machine.DockerInventory(c.Ctx)
}

// requireHostCapabilityReady checks the live probe on the target server
// (NodeLocal ops already execute there). Declaration lives on the runtime
// table; this is the per-call gate, not a module-startup check.
func (m *Module) requireHostCapabilityReady(ctx context.Context, kind string) error {
	rs, err := m.Machine.Runtimes(ctx)
	if err != nil {
		return err
	}
	return hostcap.RequireReady(snapshotFromRuntimeList(rs), kind)
}

func snapshotFromRuntimeList(rs api.RuntimeListResult) hostcap.Snapshot {
	caps := make([]hostcap.Capability, 0, len(runtimes.All))
	for _, d := range runtimes.All {
		if !d.HostCapability {
			continue
		}
		st, ok := rs.Runtimes[d.Kind]
		if !ok {
			caps = append(caps, hostcap.Capability{Kind: d.Kind, State: hostcap.StateNotInstalled})
			continue
		}
		c := hostcap.Capability{
			Kind: d.Kind, State: st.State, Version: st.Version,
			Endpoint: st.Endpoint, Flavor: st.Flavor,
			ReasonKey: st.Reason.Key, ReasonArgs: st.Reason.Args,
		}
		if c.State == "" {
			c.State = hostcap.StateNotInstalled
		}
		caps = append(caps, c)
	}
	return hostcap.Snapshot{Capabilities: caps}
}
