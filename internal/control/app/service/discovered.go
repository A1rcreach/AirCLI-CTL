package service

import (
	"fmt"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// syncDiscovered implements service.discovery.sync (discovery's own
// request, principal system:discovery): one step of its plan, decided
// again from the record and the host agent's listing now, so a step the
// plan made from an older view changes nothing it should not.
func (m *Module) syncDiscovered(c module.TypedCall[api.ServiceDiscoverySyncParams]) (any, error) {
	p := c.Params
	ref, err := ObjectRef(p.Object)
	if err != nil {
		return nil, err
	}
	switch p.Action {
	case api.SyncRegister:
		return m.registerDiscovered(c.Call, p, ref)
	case api.SyncRefresh:
		return m.refreshDiscovered(c.Call, p, ref)
	case api.SyncCollect:
		return m.collectDiscovered(c.Call, p)
	}
	return nil, fault.User(fault.Invalid, "err.detail.service.invalid_discovery_action_register_refres", map[string]string{"action": fmt.Sprint(p.Action)}, "invalid discovery action %q (register|refresh|collect)", p.Action)
}

// registerDiscovered registers the object as a new automatic service:
// observed only (registered), its monitoring off until an admin turns it
// on, collectable once the object is gone.
func (m *Module) registerDiscovered(c *module.Call, p *api.ServiceDiscoverySyncParams, ref api.DockerRef) (any, error) {
	if serviceExists(c) {
		return nil, fault.User(fault.Conflict, "err.detail.node.exists", map[string]string{"kind": "service", "name": fmt.Sprint(p.Service)}, "service %s already exists", p.Service)
	}
	o, err := m.Adopter().Resolve(c.Ctx, ref)
	if err != nil {
		return nil, err
	}
	mon := monitorFromAPI(api.ServiceMonitorConfig{}, false)
	rec, err := m.Adopter().Bind(c.Ctx, o, Binding{Name: p.Service, Origin: svc.OriginRegistered, Auto: true, Monitor: mon})
	if err != nil {
		return nil, err
	}
	rec.Note = "discovered " + o.Label()
	st, err := m.put(c, rec, 0, event{api.EventServiceRegistered, p.Service, "discovered " + o.Label()}, nil, nil)
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.service.discovered_registered", "object", o.Label(), "name", p.Service)), nil
}

// refreshDiscovered follows a bound object: a container recreated under
// its name (another ID) and the anchors the object uses now. A record
// AirCreach manages the container of is left alone (its install decides
// the container).
func (m *Module) refreshDiscovered(c *module.Call, p *api.ServiceDiscoverySyncParams, ref api.DockerRef) (any, error) {
	rec, _, err := m.load(c.Ctx, p.Service)
	if err != nil {
		return nil, err
	}
	d := rec.Spec.Runtime.Docker
	switch {
	case p.Revision != rec.Revision:
		return nil, fault.User(fault.Conflict, "err.detail.service.is_at_revision_not", map[string]string{"service": fmt.Sprint(p.Service), "revision": fmt.Sprint(rec.Revision), "value": fmt.Sprint(p.Revision)}, "service %s is at revision %d, not %d", p.Service, rec.Revision, p.Revision)
	case d == nil || d.Project != ref.Project || d.Container != ref.Name:
		return nil, fault.User(fault.Conflict, "err.detail.service.is_not", map[string]string{"service": fmt.Sprint(p.Service), "value": fmt.Sprint(p.Object)}, "service %s is not %s", p.Service, p.Object)
	case managedContainer(rec):
		return nil, fault.User(fault.Conflict, "err.detail.service.service_managed_install_decides_container", map[string]string{"service": fmt.Sprint(p.Service)}, "service %s is managed: its install decides its container", p.Service)
	}
	o, err := m.Adopter().Resolve(c.Ctx, ref)
	if err != nil {
		return nil, err
	}
	next := rec
	nd := *d
	nd.ID = o.Spec.ID
	next.Spec.Runtime.Docker = &nd
	next.Monitor.Anchors = slices.Clone(o.Anchors)
	if nd.ID == d.ID && slices.Equal(next.Monitor.Anchors, rec.Monitor.Anchors) {
		return api.OpResult{Text: api.Result("result.service.current", "name", p.Service)}, nil
	}
	st, err := m.put(c, next, rec.Revision, event{api.EventServiceUpdated, p.Service, "follows " + o.Label()}, nil, nil)
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.service.follows", "name", p.Service, "object", o.Label())), nil
}

// collectDiscovered deletes an automatic service whose object is gone:
// only a collectable record (discovered, never taken over) whose object
// the docker runtime, listed now, no longer has.
func (m *Module) collectDiscovered(c *module.Call, p *api.ServiceDiscoverySyncParams) (any, error) {
	rec, _, err := m.load(c.Ctx, p.Service)
	if err != nil {
		return nil, err
	}
	switch {
	case p.Revision != rec.Revision:
		return nil, fault.User(fault.Conflict, "err.detail.service.is_at_revision_not", map[string]string{"service": fmt.Sprint(p.Service), "revision": fmt.Sprint(rec.Revision), "value": fmt.Sprint(p.Revision)}, "service %s is at revision %d, not %d", p.Service, rec.Revision, p.Revision)
	case !rec.Collectable():
		return nil, fault.User(fault.Conflict, "err.detail.service.service_discovered_taken_admin_deletes", map[string]string{"service": fmt.Sprint(p.Service)}, "service %s was not discovered or was taken over: only an admin deletes it", p.Service)
	case rec.Installed:
		return nil, fault.User(fault.Conflict, "err.detail.service.is_installed", map[string]string{"service": fmt.Sprint(p.Service)}, "service %s is installed", p.Service)
	}
	all, err := m.Machine.Candidates(c.Ctx)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(all.Runtimes, func(r api.CandidateRuntime) bool { return r.Kind == string(svc.RuntimeDocker) && r.Listed }) {
		return nil, fault.User(fault.Conflict, "err.detail.service.docker_runtime_listed_nothing_proven_gone", nil, "the docker runtime is not listed: nothing is proven gone")
	}
	key := refKey(wireRef(rec.Spec))
	if slices.ContainsFunc(all.Candidates, func(x api.Candidate) bool { return x.Ref.Docker != nil && refKey(x.Ref) == key }) {
		return nil, fault.User(fault.Conflict, "err.detail.service.object_service_back", map[string]string{"service": fmt.Sprint(p.Service)}, "the object of service %s is back", p.Service)
	}
	st, err := m.commit(c, change{Delete: p.Service, Expect: rec.Revision}, event{api.EventServiceDeleted, p.Service, p.Object + " is gone (discovery)"}, p.Service, rec.Revision, forgetStep(p.Service))
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.service.removed_gone", "name", p.Service, "object", p.Object)), nil
}
