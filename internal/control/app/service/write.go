package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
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
		return svc.Spec{}, fault.New(fault.Invalid, "invalid service contract: %v", err)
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

func monitorFromAPI(c api.ServiceMonitorConfig, kind string) svc.MonitorConfig {
	enabled := true
	if k, ok := svc.Kinds[kind]; ok {
		enabled = k.MonitorByDefault
	}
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
	h := svc.History{
		Enabled: c.History.Enabled, Interval: c.History.Interval, RawRetention: c.History.RawRetention,
		Aggregate: c.History.Aggregate, AggRetention: c.History.AggRetention,
	}
	return svc.MonitorConfig{Enabled: enabled, Paths: paths, ExternalDeps: deps, History: h}
}

func monitorToAPI(m svc.MonitorConfig) api.ServiceMonitorConfig {
	en := m.Enabled
	return api.ServiceMonitorConfig{Enabled: &en, Paths: m.Paths, ExternalDeps: m.ExternalDeps,
		History: api.ServiceHistoryConfig{
			Enabled: m.History.Enabled, Interval: m.History.Interval, RawRetention: m.History.RawRetention,
			Aggregate: m.History.Aggregate, AggRetention: m.History.AggRetention,
		}}
}

// checkSpec validates a normalized contract for origin. Whether the run
// identity exists and may be used is the host agent's floor (service.register).
func checkSpec(s svc.Spec, origin svc.Origin, grants []string, ops svc.Identity) error {
	if err := s.Validate(origin); err != nil {
		return err
	}
	if s.Desired.Policy == svc.PolicyAuto && !svc.Proposed(s, origin, grants, ops).Plain {
		return fault.New(fault.Denied, "policy auto is only for plain managed services (ops identity, strict hardening, no exceptions, not kind system)")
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
			return fault.New(fault.Conflict, "unit %s already exists; an admin can adopt it", unit)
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
				return fault.New(fault.Conflict, "%s already belongs to service %s", refLabel(ref), r.Name())
			}
		}
		return nil
	})
}

// project is what a service records of the compose project named name
// (the host agent lists it while a container carries its label), with
// its observation.
func (m *Module) project(ctx context.Context, name string) (svc.DockerSpec, api.StateObjectResult, error) {
	if err := validate.ComposeProject(name); err != nil {
		return svc.DockerSpec{}, api.StateObjectResult{}, err
	}
	all, err := m.Machine.Candidates(ctx)
	if err != nil {
		return svc.DockerSpec{}, api.StateObjectResult{}, err
	}
	i := slices.IndexFunc(all.Candidates, func(x api.Candidate) bool { return x.Ref.Docker != nil && x.Ref.Docker.Project == name })
	if i < 0 {
		return svc.DockerSpec{}, api.StateObjectResult{}, fault.New(fault.NotFound, "no compose project %s (no container carries its label; is the docker runtime ready?)", name)
	}
	o, err := m.Machine.Object(ctx, api.StateObjectParams{Ref: all.Candidates[i].Ref})
	if err != nil {
		return svc.DockerSpec{}, o, err
	}
	if !o.Present || o.Native.Compose == nil {
		return svc.DockerSpec{}, o, fault.New(fault.Conflict, "compose project %s is gone (%s %s)", name, o.Phase, o.Reason)
	}
	return svc.DockerSpec{Project: name}, o, nil
}

// adoptProject binds a compose project (Ref names it) to a new service,
// or again to the service of the same project: its group start, stop and
// restart, its rebuild and its file then act through AirCreach. Nothing
// changes on the machine; the desired state is the one observed.
func (m *Module) adoptProject(c *module.Call, p *api.ServiceAdoptParams) (any, error) {
	if p.Ref.Kind != string(svc.RuntimeDocker) || p.Ref.Docker == nil || p.Ref.Docker.Project == "" {
		return nil, fault.New(fault.Invalid, "a compose adoption names a compose project")
	}
	name := p.Ref.Docker.Project
	if reserved(p.Name) {
		return nil, fault.New(fault.Invalid, "service names starting with airctl are reserved")
	}
	next := svc.Record{Origin: svc.OriginAdopted, Monitor: monitorFromAPI(api.ServiceMonitorConfig{}, p.Kind), Spec: svc.Spec{Name: p.Name, Kind: p.Kind, Runtime: svc.RuntimeSpec{Kind: svc.RuntimeDocker}}}
	if c.Grant.Resource.Service != nil {
		rec, _, err := m.load(c.Ctx, p.Name)
		if err != nil {
			return nil, err
		}
		if err := stale(c, rec); err != nil {
			return nil, err
		}
		if d := rec.Spec.Runtime.Docker; d == nil || d.Project != name {
			return nil, fault.New(fault.Conflict, "service %s already exists and is not compose project %s", p.Name, name)
		}
		if rec.Kind() != p.Kind {
			return nil, fault.New(fault.Conflict, "service %s has kind %s", p.Name, rec.Kind())
		}
		next.ID, next.Revision, next.Note, next.Monitor, next.Spec.Description, next.Spec.DependsOn = rec.ID, rec.Revision, rec.Note, rec.Monitor, rec.Spec.Description, rec.Spec.DependsOn
		next.Spec.Desired.Policy = rec.Spec.Desired.Policy
	}
	ds, o, err := m.project(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := m.unclaimed(c.Ctx, api.RuntimeRef{Kind: string(svc.RuntimeDocker), Docker: &api.DockerRef{Project: name}}, p.Name); err != nil {
		return nil, err
	}
	next.Spec.Runtime.Docker = &ds
	next.Spec.Desired.State = svc.RunStopped
	switch o.Phase {
	case "running", "starting", "degraded":
		next.Spec.Desired.State = svc.RunRunning
	}
	ops, _, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	next.Spec.Normalize(svc.OriginAdopted, ops)
	if err := checkSpec(next.Spec, svc.OriginAdopted, nil, ops); err != nil {
		return nil, err
	}
	preview := sha256hex.Sum([]byte(svc.Digest(next.Spec) + ":" + next.Spec.Desired.State + ":" + strconv.FormatInt(next.Revision, 10)))
	res, err := m.previewed(c, p, next, preview, "compose project "+name, event{api.EventServiceAdopted, p.Name, "compose project " + name})
	if err != nil || p.DryRun {
		return res, err
	}
	res.Message = "compose project " + name + " adopted by " + p.Name + " (" + o.Phase + "); service start, stop and restart act on all its containers, service compose import records its file"
	return res, nil
}

// container is what a service records of the container named name: its
// ID as the host agent's candidates report it and its restart policy as the
// host agent observes it (state.object), with that observation.
func (m *Module) container(ctx context.Context, name string) (svc.DockerSpec, api.StateObjectResult, error) {
	if err := validate.ContainerName(name); err != nil {
		return svc.DockerSpec{}, api.StateObjectResult{}, err
	}
	all, err := m.Machine.Candidates(ctx)
	if err != nil {
		return svc.DockerSpec{}, api.StateObjectResult{}, err
	}
	i := slices.IndexFunc(all.Candidates, func(x api.Candidate) bool { return x.Ref.Docker != nil && x.Ref.Docker.Name == name })
	if i < 0 {
		return svc.DockerSpec{}, api.StateObjectResult{}, fault.New(fault.NotFound, "no container named %s (is the docker runtime ready? see runtime list)", name)
	}
	ref := all.Candidates[i].Ref
	o, err := m.Machine.Object(ctx, api.StateObjectParams{Ref: ref})
	if err != nil {
		return svc.DockerSpec{}, o, err
	}
	if !o.Present || o.Native.Docker == nil {
		return svc.DockerSpec{}, o, fault.New(fault.Conflict, "container %s is gone (%s %s)", name, o.Phase, o.Reason)
	}
	return svc.DockerSpec{Container: name, ID: ref.Docker.ID, Restart: o.Native.Docker.Restart}, o, nil
}

// workload is what a service records of the workload ns/kind/name: its
// UID as the host agent's candidates report it and the replicas a start
// restores (its replicas now, at least 1; none for a DaemonSet), with the
// host agent's observation and why it is only observed (a GitOps tool
// manages it: "" = adoptable).
func (m *Module) workload(ctx context.Context, r api.KubeRef) (svc.KubeSpec, api.StateObjectResult, string, error) {
	k := svc.KubeSpec{Namespace: r.Namespace, Kind: r.Kind, Name: r.Name}
	if err := validate.KubeName(r.Namespace, "namespace"); err != nil {
		return k, api.StateObjectResult{}, "", err
	}
	if err := validate.KubeKind(r.Kind); err != nil {
		return k, api.StateObjectResult{}, "", err
	}
	if err := validate.KubeName(r.Name, "workload name"); err != nil {
		return k, api.StateObjectResult{}, "", err
	}
	label := r.Namespace + "/" + r.Kind + "/" + r.Name
	all, err := m.Machine.Candidates(ctx)
	if err != nil {
		return k, api.StateObjectResult{}, "", err
	}
	i := slices.IndexFunc(all.Candidates, func(x api.Candidate) bool {
		return x.Ref.Kube != nil && x.Ref.Kube.Namespace == r.Namespace && x.Ref.Kube.Kind == r.Kind && x.Ref.Kube.Name == r.Name
	})
	if i < 0 {
		return k, api.StateObjectResult{}, "", fault.New(fault.NotFound, "no workload %s (is the kube runtime ready and the namespace allowed? see runtime list)", label)
	}
	cand := all.Candidates[i]
	o, err := m.Machine.Object(ctx, api.StateObjectParams{Ref: cand.Ref})
	if err != nil {
		return k, o, "", err
	}
	if !o.Present || o.Native.Kube == nil {
		return k, o, "", fault.New(fault.Conflict, "workload %s is gone (%s %s)", label, o.Phase, o.Reason)
	}
	k.UID, k.Replicas = cand.Ref.Kube.UID, o.Native.Kube.Replicas
	return k, o, cand.Observed, nil
}

func (m *Module) create(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceCreateParams)
	s, err := specFromAPI(p.ServiceSpec)
	if err != nil {
		return nil, err
	}
	if reserved(s.Name) {
		return nil, fault.New(fault.Invalid, "service names starting with airctl are reserved")
	}
	ops, h, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	s.Normalize(svc.OriginManaged, ops)
	if k, ok := svc.Kinds[s.Kind]; ok && !k.Creatable {
		return nil, fault.New(fault.Denied, "kind %s does not allow creating new services", s.Kind)
	}
	if err := checkSpec(s, svc.OriginManaged, nil, ops); err != nil {
		return nil, err
	}
	if c.Grant.Resource.Service != nil {
		return nil, fault.New(fault.Conflict, "service %s already exists; use service update to change its contract", s.Name)
	}
	// An existing unit of the same name is only acceptable to an admin, who
	// adopts it before install; install checks again either way.
	if !c.Grant.Full() && s.Runtime.Systemd != nil {
		if err := m.unitFree(c.Ctx, s.Runtime.Systemd.Unit.Name); err != nil {
			return nil, err
		}
	}
	target := svc.TargetDir(h.Root, s)
	rec := svc.Record{Spec: s, Monitor: monitorFromAPI(p.Monitor, s.Kind), Origin: svc.OriginManaged}
	st, err := m.put(c, rec, 0, event{api.EventServiceCreated, s.Name, target}, nil, nil)
	if err != nil {
		return nil, err
	}
	return result(st, "service "+s.Name+" created at "+target), nil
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
		return nil, fault.New(fault.Conflict, "service %s is at revision %d, not %d", s.Name, rec.Revision, p.Revision)
	}
	ops, _, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	s.Normalize(rec.Origin, ops)
	old := rec.Spec
	switch {
	case s.Kind != old.Kind:
		return nil, fault.New(fault.Conflict, "service %s has kind %s; the kind cannot change", s.Name, old.Kind)
	case s.Runtime.Kind != old.Runtime.Kind:
		return nil, fault.New(fault.Conflict, "service %s runs on %s; the runtime cannot change", s.Name, old.Runtime.Kind)
	case s.UnitName() != old.UnitName():
		return nil, fault.New(fault.Conflict, "service %s has unit %q; the unit cannot change", s.Name, old.UnitName())
	}
	if why := sameObject(rec, &s); why != "" {
		return nil, fault.New(fault.Conflict, "%s", why)
	}
	if err := checkSpec(s, rec.Origin, apps.Kinds(), ops); err != nil {
		return nil, err
	}
	next := rec
	next.Spec = s
	if p.Monitor != nil {
		next.Monitor = monitorFromAPI(*p.Monitor, s.Kind)
	}
	st, err := m.put(c, next, rec.Revision, event{api.EventServiceUpdated, s.Name, ""}, nil, nil)
	if err != nil {
		return nil, err
	}
	msg := "service " + s.Name + " contract updated"
	if svc.Digest(s) != svc.Digest(old) {
		if len(apps) > 0 {
			msg += "; its grants no longer match and must be renewed"
		}
		switch {
		case rec.Installed && managedContainer(rec):
			msg += "; run service uninstall and install to apply it"
		case rec.Installed:
			msg += "; run service install to apply it"
		}
	}
	return result(st, msg), nil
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
		return nil, fault.New(fault.Conflict, "service %s is installed; uninstall it first", name)
	}
	st, err := m.commit(c, change{Delete: name, Expect: rec.Revision}, event{api.EventServiceDeleted, name, ""}, name, rec.Revision, forgetStep(name))
	if err != nil {
		return nil, err
	}
	return result(st, "service "+name+" deleted (data directory kept)"), nil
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
	ops, _, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	if d.Policy == svc.PolicyAuto && !svc.Classify(rec, apps.Kinds(), ops).Plain {
		return nil, fault.New(fault.Invalid, "policy auto is only for plain managed services (ops identity, strict hardening, no exceptions, not kind system)")
	}
	next := rec
	next.Spec.Desired = d
	st, err := m.put(c, next, rec.Revision, event{api.EventServiceDesiredStateChanged, rec.Name(), d.State + " policy=" + d.Policy}, nil, nil)
	if err != nil {
		return nil, err
	}
	return result(st, "desired state of "+rec.Name()+" updated"), nil
}

func (m *Module) register(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceRegisterParams)
	if p.Note != "" {
		if err := validate.Text(p.Note, "note", 300); err != nil {
			return nil, err
		}
	}
	if c.Grant.Resource.Service != nil {
		return nil, fault.New(fault.Conflict, "service %s already exists", p.Name)
	}
	ops, _, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	s := svc.Spec{Name: p.Name, Kind: p.Kind, Runtime: svc.RuntimeSpec{Kind: svc.RuntimeKind(p.Ref.Kind)},
		ListenPorts: p.Ports}
	mon := svc.MonitorConfig{Enabled: true, Paths: p.Paths, ExternalDeps: p.ExternalDeps}
	if p.Ref.Systemd != nil {
		s.Runtime.Systemd = &svc.SystemdSpec{Run: svc.RunIdentity{User: p.Run.User, Group: p.Run.Group}, Unit: svc.UnitConfig{Name: p.Ref.Systemd.Unit}}
	}
	if d := p.Ref.Docker; d != nil {
		if p.Run != (api.RunIdentity{}) {
			return nil, fault.New(fault.Invalid, "a container declares no run identity (its image decides)")
		}
		get := func() (svc.DockerSpec, api.StateObjectResult, error) { return m.container(c.Ctx, d.Name) }
		if d.Project != "" {
			get = func() (svc.DockerSpec, api.StateObjectResult, error) { return m.project(c.Ctx, d.Project) }
		}
		ds, _, err := get()
		if err != nil {
			return nil, err
		}
		s.Runtime.Docker = &ds
	}
	if k := p.Ref.Kube; k != nil {
		if p.Run != (api.RunIdentity{}) {
			return nil, fault.New(fault.Invalid, "a workload declares no run identity (its pod spec decides)")
		}
		ks, _, _, err := m.workload(c.Ctx, *k)
		if err != nil {
			return nil, err
		}
		s.Runtime.Kube = &ks
	}
	s.Normalize(svc.OriginRegistered, ops)
	if err := checkSpec(s, svc.OriginRegistered, nil, ops); err != nil {
		return nil, err
	}
	if err := m.unclaimed(c.Ctx, wireRef(s), p.Name); err != nil {
		return nil, err
	}
	rec := svc.Record{Spec: s, Monitor: mon, Origin: svc.OriginRegistered, Note: p.Note}
	st, err := m.put(c, rec, 0, event{api.EventServiceRegistered, p.Name, strings.Join(mon.Paths, ",")}, nil, nil)
	if errors.Is(err, fault.Conflict) {
		return nil, fault.New(fault.Conflict, "service %s already exists", p.Name)
	}
	if err != nil {
		return nil, err
	}
	return result(st, "service "+p.Name+" registered"), nil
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
	return nil, fault.New(fault.Invalid, "invalid adoption source %q (unit|container|compose|workload|process)", p.Source)
}

// previewed finishes an adoption: a dry run answers the result with its
// preview, the real run must carry it, then records next.
func (m *Module) previewed(c *module.Call, p *api.ServiceAdoptParams, next svc.Record, preview, what string, ev event, after ...api.Step) (api.ServiceAdoptResult, error) {
	res := api.ServiceAdoptResult{Preview: preview, Spec: SpecToAPI(next.Spec), Steps: intents(after)}
	switch {
	case p.DryRun:
		res.Message = what + " would be adopted by " + p.Name + "; adopt again with this preview to record it"
		return res, nil
	case p.Preview == "":
		return res, fault.New(fault.Invalid, "adopt with dry_run first and send back its preview")
	case p.Preview != preview:
		return res, fault.New(fault.Conflict, "service %s or %s changed since the preview; preview again", p.Name, what)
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
		return nil, fault.New(fault.Invalid, "a unit adoption names a systemd unit")
	}
	unit := p.Ref.Systemd.Unit
	if err := validate.UnitName(unit); err != nil {
		return nil, err
	}
	if !strings.HasSuffix(unit, ".service") || strings.HasPrefix(unit, "airctl") {
		return nil, fault.New(fault.Invalid, "only non-airctl .service units can be adopted")
	}
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := stale(c, rec); err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged || rec.Installed {
		return nil, fault.New(fault.Conflict, "adopt needs a created, not yet installed managed service %s (service create first)", p.Name)
	}
	if rec.Kind() != p.Kind {
		return nil, fault.New(fault.Conflict, "service %s has kind %s", p.Name, rec.Kind())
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
		return nil, fault.New(fault.NotFound, "unit %s does not exist", unit)
	}
	if why := cands.Candidates[i].Blocked; why != "" {
		return nil, fault.New(fault.SafetyCheck, "unit %s cannot be adopted: %s", unit, why)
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
	res.Message = "unit " + unit + " adopted by " + p.Name + ". Run service install to add AirCreach's drop-in; service uninstall removes it again."
	return res, nil
}

// adoptContainer binds a container (Ref names it by name) to a new
// service, or again to the docker service of the same container name
// after the container was recreated (its ID changed). Nothing changes on
// the machine: the desired state is the one observed (an adoption never
// starts or stops), the restart policy the one the container has.
func (m *Module) adoptContainer(c *module.Call, p *api.ServiceAdoptParams) (any, error) {
	if p.Ref.Kind != string(svc.RuntimeDocker) || p.Ref.Docker == nil {
		return nil, fault.New(fault.Invalid, "a container adoption names a docker container")
	}
	name := p.Ref.Docker.Name
	if reserved(p.Name) {
		return nil, fault.New(fault.Invalid, "service names starting with airctl are reserved")
	}
	next := svc.Record{Origin: svc.OriginAdopted, Monitor: monitorFromAPI(api.ServiceMonitorConfig{}, p.Kind), Spec: svc.Spec{Name: p.Name, Kind: p.Kind, Runtime: svc.RuntimeSpec{Kind: svc.RuntimeDocker}}}
	if c.Grant.Resource.Service != nil {
		rec, _, err := m.load(c.Ctx, p.Name)
		if err != nil {
			return nil, err
		}
		if err := stale(c, rec); err != nil {
			return nil, err
		}
		if d := rec.Spec.Runtime.Docker; d == nil || d.Container != name {
			return nil, fault.New(fault.Conflict, "service %s already exists and is not container %s", p.Name, name)
		}
		if rec.Kind() != p.Kind {
			return nil, fault.New(fault.Conflict, "service %s has kind %s", p.Name, rec.Kind())
		}
		next.ID, next.Revision, next.Note, next.Monitor, next.Spec.Description, next.Spec.DependsOn = rec.ID, rec.Revision, rec.Note, rec.Monitor, rec.Spec.Description, rec.Spec.DependsOn
		next.Spec.Desired.Policy = rec.Spec.Desired.Policy
	}
	ds, o, err := m.container(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if id := p.Ref.Docker.ID; id != "" && id != ds.ID {
		return nil, fault.New(fault.Conflict, "container %s is %s now, not %s", name, ds.ID, id)
	}
	if err := m.unclaimed(c.Ctx, api.RuntimeRef{Kind: string(svc.RuntimeDocker), Docker: &api.DockerRef{Name: name, ID: ds.ID}}, p.Name); err != nil {
		return nil, err
	}
	next.Spec.Runtime.Docker = &ds
	next.Spec.Desired.State = svc.RunStopped
	switch o.Phase {
	case "running", "starting", "degraded", "paused":
		next.Spec.Desired.State = svc.RunRunning
	}
	ops, _, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	next.Spec.Normalize(svc.OriginAdopted, ops)
	if err := checkSpec(next.Spec, svc.OriginAdopted, nil, ops); err != nil {
		return nil, err
	}
	preview := sha256hex.Sum([]byte(svc.Digest(next.Spec) + ":" + next.Spec.Desired.State + ":" + strconv.FormatInt(next.Revision, 10)))
	res, err := m.previewed(c, p, next, preview, "container "+name, event{api.EventServiceAdopted, p.Name, "container " + name})
	if err != nil || p.DryRun {
		return res, err
	}
	res.Message = "container " + name + " adopted by " + p.Name + " (" + o.Phase + "); service start, stop and restart act on it, service delete releases it (the container stays)"
	return res, nil
}

// adoptWorkload binds a Kubernetes workload that state.candidates offers
// to a service, or binds a service again to the workload created anew
// under its name (another UID). Nothing in the cluster changes: the
// desired state is the one observed (stopped when scaled to zero), the
// replicas a start restores those it has (at least 1). A workload a
// GitOps tool manages is refused: it can only be registered (observed),
// since airctl acting on it would fight that tool.
func (m *Module) adoptWorkload(c *module.Call, p *api.ServiceAdoptParams) (any, error) {
	if p.Ref.Kind != string(svc.RuntimeKube) || p.Ref.Kube == nil {
		return nil, fault.New(fault.Invalid, "a workload adoption names a Kubernetes workload")
	}
	r := *p.Ref.Kube
	label := "workload " + r.Namespace + "/" + r.Kind + "/" + r.Name
	if reserved(p.Name) {
		return nil, fault.New(fault.Invalid, "service names starting with airctl are reserved")
	}
	next := svc.Record{Origin: svc.OriginAdopted, Monitor: monitorFromAPI(api.ServiceMonitorConfig{}, p.Kind), Spec: svc.Spec{Name: p.Name, Kind: p.Kind, Runtime: svc.RuntimeSpec{Kind: svc.RuntimeKube}}}
	if c.Grant.Resource.Service != nil {
		rec, _, err := m.load(c.Ctx, p.Name)
		if err != nil {
			return nil, err
		}
		if err := stale(c, rec); err != nil {
			return nil, err
		}
		if k := rec.Spec.Runtime.Kube; k == nil || k.Namespace != r.Namespace || k.Kind != r.Kind || k.Name != r.Name {
			return nil, fault.New(fault.Conflict, "service %s already exists and is not %s", p.Name, label)
		}
		if rec.Kind() != p.Kind {
			return nil, fault.New(fault.Conflict, "service %s has kind %s", p.Name, rec.Kind())
		}
		next.ID, next.Revision, next.Note, next.Monitor, next.Spec.Description, next.Spec.DependsOn = rec.ID, rec.Revision, rec.Note, rec.Monitor, rec.Spec.Description, rec.Spec.DependsOn
		next.Spec.Desired.Policy = rec.Spec.Desired.Policy
	}
	ks, o, observed, err := m.workload(c.Ctx, r)
	if err != nil {
		return nil, err
	}
	if observed != "" {
		return nil, fault.New(fault.SafetyCheck, "%s is managed by %s: register it (observed) instead of adopting it", label, observed)
	}
	if r.UID != "" && r.UID != ks.UID {
		return nil, fault.New(fault.Conflict, "%s is %s now, not %s", label, ks.UID, r.UID)
	}
	if err := m.unclaimed(c.Ctx, api.RuntimeRef{Kind: string(svc.RuntimeKube), Kube: &api.KubeRef{Namespace: ks.Namespace, Kind: ks.Kind, Name: ks.Name, UID: ks.UID}}, p.Name); err != nil {
		return nil, err
	}
	next.Spec.Runtime.Kube = &ks
	next.Spec.Desired.State = svc.RunStopped
	switch o.Phase {
	case "running", "starting", "degraded":
		next.Spec.Desired.State = svc.RunRunning
	}
	ops, _, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	next.Spec.Normalize(svc.OriginAdopted, ops)
	if err := checkSpec(next.Spec, svc.OriginAdopted, nil, ops); err != nil {
		return nil, err
	}
	preview := sha256hex.Sum([]byte(svc.Digest(next.Spec) + ":" + next.Spec.Desired.State + ":" + strconv.FormatInt(next.Revision, 10)))
	res, err := m.previewed(c, p, next, preview, label, event{api.EventServiceAdopted, p.Name, label})
	if err != nil || p.DryRun {
		return res, err
	}
	res.Message = label + " adopted by " + p.Name + " (" + o.Phase + "); service start, stop and restart act on it, service delete releases it (the workload stays)"
	return res, nil
}
