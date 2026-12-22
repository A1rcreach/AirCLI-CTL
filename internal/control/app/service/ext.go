package service

import (
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// extOps are the operations of the service-scope extensions, generated
// from the operation contract (api.Extensions): a read is a public read
// like service.logs (a raw one a service operation); a write is a service operation like service.restart
// (standard confirmation), a high-danger one admin only (critical confirmation).
func (m *Module) extOps() []module.OpDef {
	var out []module.OpDef
	for _, d := range api.Extensions {
		if d.PlanOnly || d.Scope != api.ExtScopeService {
			continue
		}
		def := module.OpDef{Op: d.Op(), Class: policy.RoleRead, Effect: module.Read, Resource: m.resource, Handler: m.ext(d)}
		switch {
		case !d.Write() && d.Raw:
			def.Class = policy.ServiceOp
		case d.Write() && d.Danger == api.DangerHigh:
			def.Class, def.Effect, def.Confirm = policy.AdminOnly, module.Write, api.ConfirmCritical
		case d.Write():
			def.Class, def.Effect, def.Confirm = policy.ServiceOp, module.Write, api.ConfirmStandard
		}
		out = append(out, def)
	}
	return out
}

// extRefusal is why the record rules an extension out ("" = the runtime
// decides): a registration is only observed (its reads stay), a managed
// service not installed has no object, and a managed container is
// replaced or removed only by its own install and uninstall.
func extRefusal(rec svc.Record, d api.ExtDescriptor) api.Text {
	if why := lifecycleRefusal(rec); why.Key != "" && (d.Write() || !rec.Installed && rec.Origin == svc.OriginManaged) {
		return why
	}
	if rec.Origin == svc.OriginManaged && d.Replaces {
		return api.Detail("err.detail.service.managed_replaces", "name", rec.Name())
	}
	return api.Text{}
}

func extError(rec svc.Record, d api.ExtDescriptor) error {
	if why := lifecycleRefusal(rec); why.Key != "" && (d.Write() || !rec.Installed && rec.Origin == svc.OriginManaged) {
		return lifecycleError(rec)
	}
	if rec.Origin == svc.OriginManaged && d.Replaces {
		return fault.User(fault.Conflict, "err.detail.service.managed_replaces", map[string]string{"name": rec.Name()}, "service %s is managed by AirCreach: service uninstall removes its container, service install creates it", rec.Name())
	}
	return nil
}

// ext is the handler of one service-scope extension: a read goes to the
// host agent (state.ext); a write is one plan step service.ext on the
// service's object (expecting its identity), alone in its plan when it
// is final, and an act that replaces the object binds the record to the
// object it leaves once the plan committed.
func (m *Module) ext(d api.ExtDescriptor) module.Handler {
	return func(c *module.Call) (any, error) {
		name := targetName(c.Params)
		rec, _, err := m.load(c.Ctx, name)
		if err != nil {
			return nil, err
		}
		if string(rec.Spec.Runtime.Kind) != d.Runtime {
			return nil, fault.User(fault.Unsupported, "err.detail.service.service_service_extension", map[string]string{"service": fmt.Sprint(name), "kind": fmt.Sprint(rec.Spec.Runtime.Kind), "extension": fmt.Sprint(d.Name), "runtime": fmt.Sprint(d.Runtime)}, "service %s is a %s service; %s is an extension of %s", name, rec.Spec.Runtime.Kind, d.Name, d.Runtime)
		}
		if d.Session {
			// a session changes no spec: drift or adoption state do not hold it
			return m.session(c, name)
		}
		if err := extError(rec, d); err != nil {
			return nil, err
		}
		params, err := json.Marshal(c.Params)
		if err != nil {
			return nil, err
		}
		if !d.Write() {
			a, err := m.Machine.Ext(c.Ctx, api.ExtCall{Runtime: d.Runtime, Name: d.Name, Service: name, Params: params})
			if err != nil {
				return nil, err
			}
			return module.ExtResult(d, a)
		}
		if err := stale(c, rec); err != nil {
			return nil, err
		}
		if p, ok := c.Params.(*api.ExtKubeScaleParams); ok && (p.Replicas < 1 || p.Replicas > svc.MaxReplicas) {
			return nil, fault.User(fault.Invalid, "err.detail.service.replicas_1_service_stop_scales_zero", map[string]string{"value": fmt.Sprint(svc.MaxReplicas)}, "replicas must be 1 to %d (service stop scales to zero)", svc.MaxReplicas)
		}
		before, err := m.observe(c.Ctx, name, false)
		if err != nil {
			return nil, err
		}
		if sup := before.Capabilities.Ext[d.Name]; !sup.OK {
			return nil, refuseAPI(sup.Reason, "%s of service %s: %s", d.Name, name, sup.Reason.Key)
		}
		act, err := step(api.IntentServiceExt, name, rec.Spec.Identity(), api.ExtStep{Runtime: d.Runtime, Name: d.Name, Params: params})
		if err != nil {
			return nil, err
		}
		ev := event{api.EventServiceExtApplied, name, d.Name}
		var st api.PlanStatus
		switch {
		case d.Undo == api.UndoFinal:
			ch := change{}
			if d.Replaces {
				ch.Bind = name
			}
			st, err = m.commit(c, ch, ev, name, rec.Revision, act)
		case d.Runtime == string(svc.RuntimeKube) && d.Name == api.ExtKubeScale:
			st, err = m.put(c, scaled(rec, c.Params.(*api.ExtKubeScaleParams).Replicas), rec.Revision, ev, nil, []api.Step{act})
		default:
			st, err = m.keep(c, rec, ev, act)
		}
		if err != nil {
			return nil, err
		}
		after, _ := m.observe(c.Ctx, name, false)
		return result(st, api.Result("result.service.ext_phase", "runtime", d.Name, "name", name, "phase", after.Phase)), nil
	}
}
