package service

import (
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// extOps are the operations of the service-scope extensions, generated
// from the operation contract (api.Extensions). Every generated operation
// is ModeAuthorized and belongs to the registered-service family, so a
// service.* or service.ext.<runtime>.* grant may cover it. DangerHigh
// selects held confirmation; it does not change grant matching.
func (m *Module) extOps() []module.OpDef {
	var out []module.OpDef
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	for _, d := range api.Extensions {
		if d.PlanOnly || d.Scope != api.ExtScopeService {
			continue
		}
		def := module.OpDef{Op: d.Op(), Meta: auth, Effect: module.Read, Resource: m.resource}
		switch {
		case d.Write() && d.Danger == api.DangerHigh:
			def.Effect, def.Confirm = module.Write, api.ConfirmCritical
		case d.Write():
			def.Effect, def.Confirm = module.Write, api.ConfirmStandard
		}
		switch {
		case d.Session:
			def = module.Typed(def, m.extSession(d))
		case d.Runtime == string(svc.RuntimeKube) && d.Name == api.ExtKubeScale:
			def = module.Typed(def, m.extKubeScale(d))
		default:
			def.Handler = m.ext(d)
			def.ParamsType = reflect.TypeOf(d.New())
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
		if err := m.requireHostCapabilityReady(c.Ctx, d.Runtime); err != nil {
			return nil, err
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

func (m *Module) extSession(d api.ExtDescriptor) func(module.TypedCall[api.ExecParams]) (any, error) {
	return func(c module.TypedCall[api.ExecParams]) (any, error) {
		name := c.Params.Name
		rec, _, err := m.load(c.Ctx, name)
		if err != nil {
			return nil, err
		}
		if string(rec.Spec.Runtime.Kind) != d.Runtime {
			return nil, fault.User(fault.Unsupported, "err.detail.service.service_service_extension", map[string]string{"service": fmt.Sprint(name), "kind": fmt.Sprint(rec.Spec.Runtime.Kind), "extension": fmt.Sprint(d.Name), "runtime": fmt.Sprint(d.Runtime)}, "service %s is a %s service; %s is an extension of %s", name, rec.Spec.Runtime.Kind, d.Name, d.Runtime)
		}
		if err := m.requireHostCapabilityReady(c.Ctx, d.Runtime); err != nil {
			return nil, err
		}
		// a session changes no spec: drift or adoption state do not hold it
		return m.session(c.Call, name, c.Params)
	}
}

func (m *Module) extKubeScale(d api.ExtDescriptor) func(module.TypedCall[api.ExtKubeScaleParams]) (any, error) {
	return func(c module.TypedCall[api.ExtKubeScaleParams]) (any, error) {
		p := c.Params
		name := p.Name
		rec, _, err := m.load(c.Ctx, name)
		if err != nil {
			return nil, err
		}
		if string(rec.Spec.Runtime.Kind) != d.Runtime {
			return nil, fault.User(fault.Unsupported, "err.detail.service.service_service_extension", map[string]string{"service": fmt.Sprint(name), "kind": fmt.Sprint(rec.Spec.Runtime.Kind), "extension": fmt.Sprint(d.Name), "runtime": fmt.Sprint(d.Runtime)}, "service %s is a %s service; %s is an extension of %s", name, rec.Spec.Runtime.Kind, d.Name, d.Runtime)
		}
		if err := m.requireHostCapabilityReady(c.Ctx, d.Runtime); err != nil {
			return nil, err
		}
		if err := extError(rec, d); err != nil {
			return nil, err
		}
		if err := stale(c.Call, rec); err != nil {
			return nil, err
		}
		if p.Replicas < 1 || p.Replicas > svc.MaxReplicas {
			return nil, fault.User(fault.Invalid, "err.detail.service.replicas_1_service_stop_scales_zero", map[string]string{"value": fmt.Sprint(svc.MaxReplicas)}, "replicas must be 1 to %d (service stop scales to zero)", svc.MaxReplicas)
		}
		params, err := json.Marshal(p)
		if err != nil {
			return nil, err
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
		st, err := m.put(c.Call, scaled(rec, p.Replicas), rec.Revision, ev, nil, []api.Step{act})
		if err != nil {
			return nil, err
		}
		after, _ := m.observe(c.Ctx, name, false)
		return result(st, api.Result("result.service.ext_phase", "runtime", d.Name, "name", name, "phase", after.Phase)), nil
	}
}
