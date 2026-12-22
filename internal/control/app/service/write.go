package service

import (
	"fmt"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dmon "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// specFromAPI converts the wire contract into the domain contract. Both
// carry identical JSON tags (a parity test guards that), so the
// conversion is a strict JSON round trip.
func specFromAPI(a api.ServiceSpec) (svc.Spec, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return svc.Spec{}, err
	}
	var s svc.Spec
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return svc.Spec{}, fault.User(fault.Invalid, "err.detail.service.invalid_service_contract", nil, "invalid service contract: %v", err)
	}
	return s, nil
}

// SpecToAPI converts the domain contract into the wire contract.
func SpecToAPI(s svc.Spec) api.ServiceSpec {
	b, _ := json.Marshal(s)
	var a api.ServiceSpec
	_ = json.Unmarshal(b, &a)
	return a
}

// monitorFromAPI is the monitoring c asks for; enabled is whether it
// monitors when c does not say (monitorDefault).
func monitorFromAPI(c api.ServiceMonitorConfig, enabled bool) svc.MonitorConfig {
	if c.Enabled != nil {
		enabled = *c.Enabled
	}
	paths, deps := c.Paths, c.ExternalDeps
	if paths == nil {
		paths = []string{}
	}
	if deps == nil {
		deps = []string{}
	}
	col := dmon.Collect{Enabled: c.Collect.Enabled, Interval: c.Collect.IntervalSeconds, Retention: c.Collect.RetentionDays, Metrics: []dmon.Metric{}}
	for _, x := range c.Collect.Metrics {
		col.Metrics = append(col.Metrics, dmon.Metric(x))
	}
	alerts := []dmon.Alert{}
	for _, a := range c.Alerts {
		alerts = append(alerts, dmon.Alert{Metric: dmon.Metric(a.Metric), Op: dmon.Op(a.Op), Threshold: a.Threshold, For: a.ForSeconds})
	}
	return svc.MonitorConfig{Enabled: enabled, Paths: paths, ExternalDeps: deps, Anchors: []string{}, Collect: col, Alerts: alerts}
}

func monitorToAPI(m svc.MonitorConfig) api.ServiceMonitorConfig {
	en := m.Enabled
	out := api.ServiceMonitorConfig{Enabled: &en, Paths: m.Paths, ExternalDeps: m.ExternalDeps,
		Collect: api.ServiceCollectConfig{Enabled: m.Collect.Enabled, IntervalSeconds: m.Collect.Interval, RetentionDays: m.Collect.Retention, Metrics: []string{}},
		Alerts:  []api.MonitorAlertRule{}}
	for _, x := range m.Collect.Metrics {
		out.Collect.Metrics = append(out.Collect.Metrics, string(x))
	}
	for _, a := range m.Alerts {
		out.Alerts = append(out.Alerts, AlertToAPI(a))
	}
	return out
}

// AlertToAPI is an alert rule on the wire.
func AlertToAPI(a dmon.Alert) api.MonitorAlertRule {
	return api.MonitorAlertRule{Metric: string(a.Metric), Op: string(a.Op), Threshold: a.Threshold, ForSeconds: a.For}
}

// checkSpec validates a normalized contract for origin. Whether the run
// identity exists and may be used is the host agent's floor (service.register).
func checkSpec(s svc.Spec, origin svc.Origin, grants []string, ops svc.Identity) error {
	if err := s.Validate(origin); err != nil {
		return err
	}
	if s.Desired.Policy == svc.PolicyAuto && !svc.Proposed(s, origin, grants, ops).Plain {
		return fault.User(fault.Denied, "err.detail.service.policy_auto_plain_managed_services_ops", nil, "policy auto is only for plain managed services (ops identity, strict hardening, no exceptions, not kind system)")
	}
	return nil
}

// unitFree refuses a unit name systemd already knows.
func (m *Module) unitFree(ctx context.Context, unit string) error {
	st, err := m.Machine.UnitState(ctx, api.StateUnitsParams{Units: []string{unit}})
	if err != nil {
		return err
	}
	for _, u := range st.Units {
		if u.Present {
			return fault.User(fault.Conflict, "err.detail.service.unit_already_exists_admin_adopt", map[string]string{"unit": fmt.Sprint(unit)}, "unit %s already exists; an admin can adopt it", unit)
		}
	}
	return nil
}

// unclaimed refuses a runtime object (a unit, a container) already bound
// to another service record.
func (m *Module) unclaimed(ctx context.Context, ref api.RuntimeRef, self string) error {
	key := refKey(ref)
	return m.Store.Read(ctx, func(tx Repo) error {
		all, err := tx.ListServices()
		if err != nil {
			return err
		}
		for _, r := range all {
			if refKey(wireRef(r.Spec)) == key && r.Name() != self {
				return fault.User(fault.Conflict, "err.detail.service.already_belongs_to_service", map[string]string{"name": fmt.Sprint(ref.Label()), "service": fmt.Sprint(r.Name())}, "%s already belongs to service %s", ref.Label(), r.Name())
			}
		}
		return nil
	})
}

// adoptProject binds a compose project (Ref names it) to a new service,
// or again to the service of the same project (an admin taking over a
// project discovery registered: it is adopted and pinned): its group
// start, stop and restart, its rebuild and its file then act through
// AirCreach. Nothing changes on the machine; the desired state is the one
// observed.
func (m *Module) adoptProject(c *module.Call, p *api.ServiceAdoptParams) (any, error) {
	if p.Ref.Kind != string(svc.RuntimeDocker) || p.Ref.Docker == nil || p.Ref.Docker.Project == "" {
		return nil, fault.User(fault.Invalid, "err.detail.service.compose_adoption_names_compose_project", nil, "a compose adoption names a compose project")
	}
	return m.adoptDocker(c, p, api.DockerRef{Project: p.Ref.Docker.Project}, "result.adopt.compose")
}

// adoptDocker is a container's or compose project's adoption.
func (m *Module) adoptDocker(c *module.Call, p *api.ServiceAdoptParams, ref api.DockerRef, done string) (any, error) {
	if p.Home != "" || p.Group != "" {
		return nil, fault.User(fault.Invalid, "err.detail.service.adopted_service_directory_home_group", map[string]string{"adopted": fmt.Sprint(p.Source)}, "an adopted %s has no service directory (no home or group)", p.Source)
	}
	o, err := m.Adopter().Resolve(c.Ctx, ref)
	if err != nil {
		return nil, err
	}
	b := Binding{Name: p.Name, Origin: svc.OriginAdopted, Pinned: true, Monitor: monitorFromAPI(api.ServiceMonitorConfig{}, true)}
	if serviceExists(c) {
		rec, _, err := m.load(c.Ctx, p.Name)
		if err != nil {
			return nil, err
		}
		if err := stale(c, rec); err != nil {
			return nil, err
		}
		if d := rec.Spec.Runtime.Docker; d == nil || d.Project != o.Spec.Project || d.Container != o.Spec.Container {
			return nil, fault.User(fault.Conflict, "err.detail.service.already_exists_and_is_not", map[string]string{"service": fmt.Sprint(p.Name), "value": fmt.Sprint(o.Label())}, "service %s already exists and is not %s", p.Name, o.Label())
		}
		b.Prev = &rec
	}
	next, err := m.Adopter().Bind(c.Ctx, o, b)
	if err != nil {
		return nil, err
	}
	res, err := m.previewed(c, p, next, preview(next), o.Label(), event{api.EventServiceAdopted, p.Name, o.Label()})
	if err != nil || p.DryRun {
		return res, err
	}
	res.Text = api.Result(done, "object", o.Label(), "name", p.Name, "phase", o.Obs.Phase)
	return res, nil
}

func (m *Module) create(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceCreateParams)
	s, err := specFromAPI(p.ServiceSpec)
	if err != nil {
		return nil, err
	}
	if reserved(s.Name) {
		return nil, fault.User(fault.Invalid, "err.detail.service.service_names_starting_airctl_reserved", nil, "service names starting with airctl are reserved")
	}
	h, err := m.layout(c.Ctx)
	if err != nil {
		return nil, err
	}
	ops := h.ops()
	s.Normalize(svc.OriginManaged, h.defaults())
	if err := checkSpec(s, svc.OriginManaged, nil, ops); err != nil {
		return nil, err
	}
	if serviceExists(c) {
		return nil, fault.User(fault.Conflict, "err.detail.service.already_exists_use_service_updat", map[string]string{"service": fmt.Sprint(s.Name)}, "service %s already exists; use service update to change its contract", s.Name)
	}
	// An existing unit of the same name is only acceptable to a caller
	// authorized to adopt it before install; install checks again either way.
	adoptRes := policy.WithAttrs(policy.Service, s.Name, factAttrs(svc.Proposed(s, svc.OriginManaged, nil, ops)))
	canAdopt := m.CanAdopt != nil && m.CanAdopt(c.Ctx, c.Caller, adoptRes)
	if !canAdopt && s.Runtime.Systemd != nil {
		if err := m.unitFree(c.Ctx, s.Runtime.Systemd.Unit.Name); err != nil {
			return nil, err
		}
	}
	on, err := h.Roots.MonitorDefault(s.Home, s.Group)
	if err != nil {
		return nil, err
	}
	target, err := h.Roots.Dir(s)
	if err != nil {
		return nil, err
	}
	target = cmp.Or(target, s.Name)
	rec := svc.Record{Spec: s, Monitor: monitorFromAPI(p.Monitor, on), Origin: svc.OriginManaged}
	st, err := m.put(c, rec, 0, event{api.EventServiceCreated, s.Name, target}, nil, nil)
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.service.created", "name", s.Name, "path", target)), nil
}

// update replaces the contract of an existing service (compare-and-swap
// on the revision). Name, kind, backend and unit are fixed. An installed
// service keeps running its installed artifact until the next install.
func (m *Module) update(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceUpdateParams)
	s, err := specFromAPI(p.Spec)
	if err != nil {
		return nil, err
	}
	rec, apps, err := m.load(c.Ctx, s.Name)
	if err != nil {
		return nil, err
	}
	if err := stale(c, rec); err != nil {
		return nil, err
	}
	if p.Revision != 0 && p.Revision != rec.Revision {
		return nil, fault.User(fault.Conflict, "err.detail.service.is_at_revision_not", map[string]string{"service": fmt.Sprint(s.Name), "revision": fmt.Sprint(rec.Revision), "value": fmt.Sprint(p.Revision)}, "service %s is at revision %d, not %d", s.Name, rec.Revision, p.Revision)
	}
	h, err := m.layout(c.Ctx)
	if err != nil {
		return nil, err
	}
	ops := h.ops()
	s.Normalize(rec.Origin, h.defaults())
	old := rec.Spec
	switch {
	case s.Home != old.Home || s.Group != old.Group:
		return nil, fault.User(fault.Conflict, "err.detail.service.service_lives_root_group_directory_move", map[string]string{"service": fmt.Sprint(s.Name), "root": fmt.Sprint(old.Home), "group": fmt.Sprint(old.Group)}, "service %s lives in root %s group %q; its directory cannot move", s.Name, old.Home, old.Group)
	case s.Runtime.Kind != old.Runtime.Kind:
		return nil, fault.User(fault.Conflict, "err.detail.service.service_runs_runtime_change", map[string]string{"service": fmt.Sprint(s.Name), "value": fmt.Sprint(old.Runtime.Kind)}, "service %s runs on %s; the runtime cannot change", s.Name, old.Runtime.Kind)
	case s.UnitName() != old.UnitName():
		return nil, fault.User(fault.Conflict, "err.detail.service.service_unit_unit_change", map[string]string{"service": fmt.Sprint(s.Name), "unit": fmt.Sprint(old.UnitName())}, "service %s has unit %q; the unit cannot change", s.Name, old.UnitName())
	}
	if err := sameObject(rec, &s); err != nil {
		return nil, err
	}
	if err := checkSpec(s, rec.Origin, apps.Kinds(), ops); err != nil {
		return nil, err
	}
	next := rec
	next.Spec = s
	if p.Monitor != nil {
		on, err := h.Roots.MonitorDefault(s.Home, s.Group)
		if err != nil {
			return nil, err
		}
		anchors := next.Monitor.Anchors
		next.Monitor = monitorFromAPI(*p.Monitor, on)
		next.Monitor.Anchors = anchors
	}
	st, err := m.put(c, next, rec.Revision, event{api.EventServiceUpdated, s.Name, ""}, nil, nil)
	if err != nil {
		return nil, err
	}
	text := api.Result("result.service.updated", "name", s.Name)
	if svc.Digest(s) != svc.Digest(old) {
		switch {
		case len(apps) > 0 && rec.Installed && managedContainer(rec):
			text = api.Result("result.service.updated_grants_reinstall", "name", s.Name)
		case len(apps) > 0 && rec.Installed:
			text = api.Result("result.service.updated_grants_install", "name", s.Name)
		case len(apps) > 0:
			text = api.Result("result.service.updated_grants", "name", s.Name)
		case rec.Installed && managedContainer(rec):
			text = api.Result("result.service.updated_reinstall", "name", s.Name)
		case rec.Installed:
			text = api.Result("result.service.updated_install", "name", s.Name)
		}
	}
	return result(st, text), nil
}

func (m *Module) delete(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := stale(c, rec); err != nil {
		return nil, err
	}
	if rec.Installed {
		return nil, fault.User(fault.Conflict, "err.detail.service.is_installed_uninstall_it_first", map[string]string{"service": fmt.Sprint(name)}, "service %s is installed; uninstall it first", name)
	}
	st, err := m.commit(c, change{Delete: name, Expect: rec.Revision}, event{api.EventServiceDeleted, name, ""}, name, rec.Revision, forgetStep(name))
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.service.deleted", "name", name)), nil
}

// setDesired replaces the desired runtime state the loop converges to. It
// changes no artifact and runs nothing; reconcile's next pass (triggered
// by the service.desired event) reports or corrects the difference.
func (m *Module) setDesired(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceSetDesiredParams)
	rec, apps, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := stale(c, rec); err != nil {
		return nil, err
	}
	d := svc.Desired{State: p.Desired.State, Enabled: p.Desired.Enabled, Policy: p.Desired.Policy}
	if err := d.Validate(rec.Origin, rec.Spec.Runtime.Kind); err != nil {
		return nil, err
	}
	ops, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	if d.Policy == svc.PolicyAuto && !svc.Classify(rec, apps.Kinds(), ops).Plain {
		return nil, fault.User(fault.Invalid, "err.detail.service.policy_auto_plain_managed_services_ops", nil, "policy auto is only for plain managed services (ops identity, strict hardening, no exceptions, not kind system)")
	}
	next := rec
	next.Spec.Desired = d
	st, err := m.put(c, next, rec.Revision, event{api.EventServiceDesiredStateChanged, rec.Name(), d.State + " policy=" + d.Policy}, nil, nil)
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.service.desired", "name", rec.Name())), nil
}

func (m *Module) register(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceRegisterParams)
	if p.Note != "" {
		if err := validate.Text(p.Note, "note", 300); err != nil {
			return nil, err
		}
	}
	if serviceExists(c) {
		return nil, fault.User(fault.Conflict, "err.detail.node.exists", map[string]string{"kind": "service", "name": fmt.Sprint(p.Name)}, "service %s already exists", p.Name)
	}
	h, err := m.layout(c.Ctx)
	if err != nil {
		return nil, err
	}
	ops := h.ops()
	s := svc.Spec{Name: p.Name, Runtime: svc.RuntimeSpec{Kind: svc.RuntimeKind(p.Ref.Kind)},
		ListenPorts: p.Ports}
	mon := monitorFromAPI(api.ServiceMonitorConfig{Paths: p.Paths, ExternalDeps: p.ExternalDeps}, true)
	var obj *DockerObject
	if p.Ref.Systemd != nil {
		s.Runtime.Systemd = &svc.SystemdSpec{Run: svc.RunIdentity{User: p.Run.User, Group: p.Run.Group}, Unit: svc.UnitConfig{Name: p.Ref.Systemd.Unit}}
	}
	if d := p.Ref.Docker; d != nil {
		if p.Run != (api.RunIdentity{}) {
			return nil, fault.User(fault.Invalid, "err.detail.service.container_declares_run_identity_image_decides", nil, "a container declares no run identity (its image decides)")
		}
		ref := api.DockerRef{Name: d.Name}
		if d.Project != "" {
			ref = api.DockerRef{Project: d.Project}
		}
		o, err := m.Adopter().Resolve(c.Ctx, ref)
		if err != nil {
			return nil, err
		}
		s.Runtime.Docker, mon.Anchors, obj = &o.Spec, o.Anchors, &o
	}
	if k := p.Ref.Kube; k != nil {
		if p.Run != (api.RunIdentity{}) {
			return nil, fault.User(fault.Invalid, "err.detail.service.workload_declares_run_identity_pod_spec", nil, "a workload declares no run identity (its pod spec decides)")
		}
		ks, _, _, err := m.workload(c.Ctx, *k)
		if err != nil {
			return nil, err
		}
		s.Runtime.Kube = &ks
	}
	s.Normalize(svc.OriginRegistered, h.defaults())
	if err := checkSpec(s, svc.OriginRegistered, nil, ops); err != nil {
		return nil, err
	}
	if obj != nil {
		err = m.Adopter().Exclusive(c.Ctx, *obj, p.Name)
	} else {
		err = m.unclaimed(c.Ctx, wireRef(s), p.Name)
	}
	if err != nil {
		return nil, err
	}
	rec := svc.Record{Spec: s, Monitor: mon, Origin: svc.OriginRegistered, Note: p.Note}
	st, err := m.put(c, rec, 0, event{api.EventServiceRegistered, p.Name, strings.Join(mon.Paths, ",")}, nil, nil)
	if errors.Is(err, fault.Conflict) {
		return nil, fault.User(fault.Conflict, "err.detail.node.exists", map[string]string{"kind": "service", "name": fmt.Sprint(p.Name)}, "service %s already exists", p.Name)
	}
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.service.registered", "name", p.Name)), nil
}

// adopt binds an existing object of a runtime to a service (source unit,
// container or workload), or hands a live process over to one (source process). A dry run answers the contract the adoption records and
// its preview digest; the real run must carry that digest (nothing
// changed since it was shown).
func (m *Module) adopt(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceAdoptParams)
	switch p.Source {
	case "unit":
		return m.adoptUnit(c, p)
	case "container":
		return m.adoptContainer(c, p)
	case "compose":
		return m.adoptProject(c, p)
	case "workload":
		return m.adoptWorkload(c, p)
	case "process":
		return m.adoptProcess(c, p)
	}
	return nil, fault.User(fault.Invalid, "err.detail.service.invalid_adoption_source_unit_container_c", map[string]string{"source": fmt.Sprint(p.Source)}, "invalid adoption source %q (unit|container|compose|workload|process)", p.Source)
}

// previewed finishes an adoption: a dry run answers the result with its
// preview, the real run must carry it, then records next.
func (m *Module) previewed(c *module.Call, p *api.ServiceAdoptParams, next svc.Record, preview, what string, ev event, after ...api.Step) (api.ServiceAdoptResult, error) {
	res := api.ServiceAdoptResult{Preview: preview, Spec: SpecToAPI(next.Spec), Steps: intents(after)}
	switch {
	case p.DryRun:
		res.Text = api.Result("result.adopt.preview", "what", what, "name", p.Name)
		return res, nil
	case p.Preview == "":
		return res, fault.User(fault.Invalid, "err.detail.service.adopt_dry_run_first_send_back", nil, "adopt with dry_run first and send back its preview")
	case p.Preview != preview:
		return res, fault.User(fault.Conflict, "err.detail.service.service_changed_since_preview_preview_again", map[string]string{"service": fmt.Sprint(p.Name), "value": fmt.Sprint(what)}, "service %s or %s changed since the preview; preview again", p.Name, what)
	}
	st, err := m.put(c, next, next.Revision, ev, nil, after)
	if err != nil {
		return res, err
	}
	res.OpID = st.OpID
	return res, nil
}

// intents are the intents of an adoption's plan: the registration put
// adds before the steps after it.
func intents(after []api.Step) []api.Intent {
	out := []api.Intent{api.IntentServiceRegister}
	for _, s := range after {
		out = append(out, s.Intent)
	}
	return out
}

// adoptUnit binds an external systemd unit that state.candidates offers
// to a created, not yet installed managed service. Nothing on disk
// changes: install later adds airctl's drop-in on top of the unit, and
// uninstall removes it, which leaves the unit exactly as its vendor
// shipped it.
func (m *Module) adoptUnit(c *module.Call, p *api.ServiceAdoptParams) (any, error) {
	if p.Ref.Kind != string(svc.RuntimeSystemd) || p.Ref.Systemd == nil {
		return nil, fault.User(fault.Invalid, "err.detail.service.unit_adoption_names_systemd_unit", nil, "a unit adoption names a systemd unit")
	}
	unit := p.Ref.Systemd.Unit
	if err := validate.UnitName(unit); err != nil {
		return nil, err
	}
	if !strings.HasSuffix(unit, ".service") || strings.HasPrefix(unit, "airctl") {
		return nil, fault.User(fault.Invalid, "err.detail.service.service_units_whose_names_start_airctl", nil, "only non-airctl .service units can be adopted")
	}
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := stale(c, rec); err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged || rec.Installed || rec.Spec.Runtime.Systemd == nil {
		return nil, fault.User(fault.Conflict, "err.detail.service.adopt_needs_created_yet_installed_managed", map[string]string{"service": fmt.Sprint(p.Name)}, "adopt needs a created, not yet installed managed systemd service %s (service create first)", p.Name)
	}
	if err := safe(rec); err != nil {
		return nil, err
	}
	cands, err := m.Machine.Candidates(c.Ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(cands.Candidates, func(x api.Candidate) bool { return x.Source == p.Source && refKey(x.Ref) == refKey(p.Ref) })
	if i < 0 {
		return nil, fault.User(fault.NotFound, "err.detail.service.unit_does_not_exist", map[string]string{"unit": fmt.Sprint(unit)}, "unit %s does not exist", unit)
	}
	if why := cands.Candidates[i].Blocked; why.Key != "" {
		return nil, fault.User(fault.SafetyCheck, "err.detail.service.unit_cannot_be_adopted", map[string]string{"unit": fmt.Sprint(unit)}, "unit %s cannot be adopted: %s", unit, why)
	}
	if err := m.unclaimed(c.Ctx, p.Ref, p.Name); err != nil {
		return nil, err
	}
	next := rec
	next.Origin = svc.OriginAdopted
	next.Spec.Runtime.Systemd.Unit.Name = unit
	if next.Spec.Desired.Policy == svc.PolicyAuto {
		next.Spec.Desired.Policy = svc.PolicyApply // auto is for units airctl renders from scratch
	}
	preview := sha256hex.Sum([]byte(svc.Digest(next.Spec) + ":" + string(next.Origin) + ":" + strconv.FormatInt(rec.Revision, 10)))
	res, err := m.previewed(c, p, next, preview, "unit "+unit, event{api.EventServiceAdopted, p.Name, unit})
	if err != nil || p.DryRun {
		return res, err
	}
	res.Text = api.Result("result.adopt.unit", "unit", unit, "name", p.Name)
	return res, nil
}

// adoptContainer binds a container (Ref names it by name) to a new
// service, or again to the docker service of the same container name
// after the container was recreated (its ID changed) or to take over the
// container discovery registered. Nothing changes on the machine: the
// desired state is the one observed (an adoption never starts or stops),
// the restart policy the one the container has.
func (m *Module) adoptContainer(c *module.Call, p *api.ServiceAdoptParams) (any, error) {
	if p.Ref.Kind != string(svc.RuntimeDocker) || p.Ref.Docker == nil || p.Ref.Docker.Name == "" {
		return nil, fault.User(fault.Invalid, "err.detail.service.container_adoption_names_docker_container", nil, "a container adoption names a docker container")
	}
	return m.adoptDocker(c, p, api.DockerRef{Name: p.Ref.Docker.Name, ID: p.Ref.Docker.ID},
		"service start, stop and restart act on it, service delete releases it (the container stays)")
}
