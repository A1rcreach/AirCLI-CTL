package runtimes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/secretref"
)

// Extensions is what the runtime-scope extensions reach on the host agent.
type Extensions interface {
	Ext(ctx context.Context, p api.ExtCall) (api.ExtAnswer, error)
	ExtStart(ctx context.Context, p api.ExtCall) (api.OpResult, error)
	ExtTask(ctx context.Context, p api.ExtTaskParams) (api.ExtTaskResult, error)
}

// extOps are the operations of the runtime-scope extensions, generated
// from the operation contract (api.Extensions). Every generated operation
// is ModeAuthorized and belongs to the engine family, so a runtime.* or
// runtime.ext.<runtime>.* grant may cover it. DangerHigh selects held
// confirmation; it does not change grant matching.
func (m *Module) extOps() []module.OpDef {
	sys := module.SystemResource
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	out := []module.OpDef{module.Typed(module.OpDef{Op: api.OpRuntimeExtTask, Meta: auth, Effect: module.Read, Resource: sys}, m.extTask)}
	for _, d := range api.Extensions {
		if d.PlanOnly || d.Scope != api.ExtScopeRuntime {
			continue
		}
		def := module.OpDef{Op: d.Op(), Meta: auth, Effect: module.Read, Resource: sys}
		if d.Write() {
			def.Effect, def.Confirm = module.Write, api.ConfirmStandard
			if d.Danger == api.DangerHigh {
				def.Confirm = api.ConfirmCritical
			}
		}
		if d.Name == api.ExtDockerImagePull {
			def = module.Typed(def, m.extImagePull(d))
		} else {
			def.Handler = m.ext(d)
			def.ParamsType = reflect.TypeOf(d.New())
		}
		out = append(out, def)
	}
	return out
}

// ext is the handler of one runtime-scope extension: a read goes to the
// host agent (state.ext); a long task starts receipt first on the host agent
// (ext.start, its registry credential named by the secret's current
// version, opened only there); any other write is one plan step
// service.ext with the runtime as target.
func (m *Module) ext(d api.ExtDescriptor) module.Handler {
	return func(c *module.Call) (any, error) {
		if err := m.requireHostCapabilityReady(c.Ctx, d.Runtime); err != nil {
			return nil, err
		}
		params, err := json.Marshal(c.Params)
		if err != nil {
			return nil, err
		}
		call := api.ExtCall{Runtime: d.Runtime, Name: d.Name, Params: params}
		switch {
		case !d.Write():
			a, err := m.Ext.Ext(c.Ctx, call)
			if err != nil {
				return nil, err
			}
			return module.ExtResult(d, a)
		case d.Long:
			return m.Ext.ExtStart(c.Ctx, call)
		}
		payload, err := json.Marshal(api.ExtStep{Runtime: d.Runtime, Name: d.Name, Params: params})
		if err != nil {
			return nil, err
		}
		ps, err := m.Planner.Apply(c, "runtime:"+d.Runtime, 0, api.Step{Intent: api.IntentServiceExt, Target: d.Runtime, Payload: payload})
		if err != nil {
			return nil, err
		}
		return api.OpResult{OpID: ps.OpID, Text: api.Result("result.runtime.ext_applied", "runtime", d.Runtime, "name", d.Name)}, nil
	}
}

// current is the version of a secret reference a long task opens.
func (m *Module) current(ctx context.Context, ref string) (*api.SecretVersion, error) {
	r, err := secretref.Parse(ref)
	if err != nil {
		return nil, err
	}
	var meta port.SecretMeta
	err = m.Secrets.Read(ctx, func(tx port.SecretRepo) error {
		meta, err = tx.GetSecret(r.Name)
		return err
	})
	if errors.Is(err, fault.NotFound) {
		return nil, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "secret", "name": fmt.Sprint(r.Name)}, "secret %s does not exist", r.Name)
	}
	if err != nil {
		return nil, err
	}
	return &api.SecretVersion{Name: r.Name, Version: meta.Current}, nil
}

func (m *Module) extImagePull(d api.ExtDescriptor) func(module.TypedCall[api.ExtImagePullParams]) (api.OpResult, error) {
	return func(c module.TypedCall[api.ExtImagePullParams]) (api.OpResult, error) {
		if err := m.requireHostCapabilityReady(c.Ctx, d.Runtime); err != nil {
			return api.OpResult{}, err
		}
		params, err := json.Marshal(c.Params)
		if err != nil {
			return api.OpResult{}, err
		}
		call := api.ExtCall{Runtime: d.Runtime, Name: d.Name, Params: params}
		if c.Params.Auth != "" {
			if call.Credential, err = m.current(c.Ctx, c.Params.Auth); err != nil {
				return api.OpResult{}, err
			}
		}
		return m.Ext.ExtStart(c.Ctx, call)
	}
}

func (m *Module) extTask(c module.TypedCall[api.ExtTaskParams]) (api.ExtTaskResult, error) {
	return m.Ext.ExtTask(c.Ctx, *c.Params)
}
