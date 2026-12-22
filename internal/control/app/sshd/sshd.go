// Package sshd is the control service's sshd module: it validates a setting,
// renders airctl's drop-in and sends it to the host agent as a plan
// (sshd.fragment.apply); the host agent checks it against its safety floor,
// runs sshd -t and reloads ssh, or rolls the drop-in back.
package sshd

import (
	"context"
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	dsshd "github.com/A1rcreach/AirCLI-CTL/internal/sshdconf"
)

// State reads what the machine has (the host agent's state.sshd).
type State interface {
	SshdState(ctx context.Context) (api.SshdResult, error)
}

// Plans sends the request's plan (control/app/machine.Planner).
type Plans interface {
	Apply(c *module.Call, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error)
}

// Module is the sshd module of the control plane.
// Events publishes business events after a change committed
// (control/app/events).
type Events = module.EventPublisher

type Module struct {
	State   State
	Planner Plans
	Events  Events
}

// Name is the module name.
func (m *Module) Name() string { return "sshd" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	auth := policy.OpMeta{Mode: policy.ModeAuthorized}
	return []module.OpDef{
		{Op: api.OpSshdShow, Meta: auth, Effect: module.Read, Resource: module.SystemResource, Handler: m.show},
		{Op: api.OpSshdSet, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: module.SystemResource, Handler: m.set},
	}
}

func (m *Module) show(c *module.Call) (any, error) { return m.State.SshdState(c.Ctx) }

func (m *Module) set(c *module.Call) (any, error) {
	p := c.Params.(*api.SshdSetParams)
	k, v, err := dsshd.Normalize(p.Key, p.Value)
	if err != nil {
		return nil, err
	}
	now, err := m.State.SshdState(c.Ctx)
	if err != nil {
		return nil, err
	}
	settings := map[string]string{}
	for name, val := range now.Managed {
		if key := dsshd.Key(name); key != "" {
			settings[key] = val
		}
	}
	settings[k] = v
	payload, err := json.Marshal(api.SshdFragment{Content: dsshd.Render(settings)})
	if err != nil {
		return nil, err
	}
	st, err := m.Planner.Apply(c, "sshd", 0, api.Step{Intent: api.IntentSshdFragment, Target: dsshd.DropInName, Payload: payload})
	if err != nil {
		return nil, err
	}
	name := dsshd.Allowed[k].Name
	if m.Events != nil {
		m.Events.Publish(c.Ctx, api.EventSshdUpdated, name, v)
	}
	return api.OpResult{OpID: st.OpID, Text: api.Result("result.sshd.reloaded", "name", name, "version", v)}, nil
}
