package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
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

// checkSpec validates a normalized contract for origin. Whether the run
// identity exists and may be used is the daemon's floor (service.register).
func checkSpec(s svc.Spec, origin svc.Origin, approvals []string, ops svc.Identity) error {
	if err := s.Validate(origin); err != nil {
		return err
	}
	if s.Desired.Policy == svc.PolicyAuto && !svc.Proposed(s, origin, approvals, ops).Plain {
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

// unitUnclaimed refuses a unit already bound to another service record.
func (m *Module) unitUnclaimed(ctx context.Context, unit, self string) error {
	if unit == "" {
		return nil
	}
	return m.Store.Read(ctx, func(tx Repo) error {
		all, err := tx.ListServices()
		if err != nil {
			return err
		}
		for _, r := range all {
			if r.UnitName() == unit && r.Name() != self {
				return fault.New(fault.Conflict, "unit %s already belongs to service %s", unit, r.Name())
			}
		}
		return nil
	})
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
	if err := checkSpec(s, svc.OriginManaged, nil, ops); err != nil {
		return nil, err
	}
	if c.Grant.Resource.Service != nil {
		return nil, fault.New(fault.Conflict, "service %s already exists; use service update to change its contract", s.Name)
	}
	// An existing unit of the same name is only acceptable to an admin, who
	// adopts it before install; install checks again either way.
	if !c.Grant.Full() {
		if err := m.unitFree(c.Ctx, s.Unit.Name); err != nil {
			return nil, err
		}
	}
	target := svc.TargetDir(h.Root, s)
	st, err := m.put(c, svc.Record{Spec: s, Origin: svc.OriginManaged}, 0, event{api.EventServiceCreated, s.Name, target}, nil, nil)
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
	case s.Backend != old.Backend:
		return nil, fault.New(fault.Conflict, "service %s has backend %s; the backend cannot change", s.Name, old.Backend)
	case s.Unit.Name != old.Unit.Name:
		return nil, fault.New(fault.Conflict, "service %s has unit %q; the unit cannot change", s.Name, old.Unit.Name)
	}
	if err := checkSpec(s, rec.Origin, apps.Kinds(), ops); err != nil {
		return nil, err
	}
	next := rec
	next.Spec = s
	st, err := m.put(c, next, rec.Revision, event{api.EventServiceUpdated, s.Name, ""}, nil, nil)
	if err != nil {
		return nil, err
	}
	msg := "service " + s.Name + " contract updated"
	if svc.Digest(s) != svc.Digest(old) {
		if len(apps) > 0 {
			msg += "; its approvals no longer match and must be renewed"
		}
		if rec.Installed {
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
	if rec.Origin == svc.OriginRegistered && rec.UnitName() == "" && d.State != "" {
		return nil, fault.New(fault.Invalid, "service %s has no unit; its desired state cannot be %s", rec.Name(), d.State)
	}
	if err := d.Validate(rec.Origin); err != nil {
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
	st, err := m.put(c, next, rec.Revision, event{api.EventServiceDesiredSet, rec.Name(), d.State + " policy=" + d.Policy}, nil, nil)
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
	s := svc.Spec{Name: p.Name, Kind: p.Kind, Backend: svc.BackendKind(p.Backend),
		Run:     svc.RunIdentity{User: p.Run.User, Group: p.Run.Group},
		Unit:    svc.UnitConfig{Name: p.Unit},
		Monitor: svc.MonitorScope{Paths: p.Paths, Ports: p.Ports, Containers: p.Containers, ExternalDeps: p.ExternalDeps}}
	s.Normalize(svc.OriginRegistered, ops)
	if err := checkSpec(s, svc.OriginRegistered, nil, ops); err != nil {
		return nil, err
	}
	if err := m.unitUnclaimed(c.Ctx, p.Unit, p.Name); err != nil {
		return nil, err
	}
	rec := svc.Record{Spec: s, Origin: svc.OriginRegistered, Note: p.Note}
	st, err := m.put(c, rec, 0, event{api.EventServiceRegistered, p.Name, strings.Join(s.Monitor.Paths, ",")}, nil, nil)
	if errors.Is(err, fault.Conflict) {
		return nil, fault.New(fault.Conflict, "service %s already exists", p.Name)
	}
	if err != nil {
		return nil, err
	}
	return result(st, "service "+p.Name+" registered"), nil
}

// adopt binds an existing external unit to a created, not yet installed
// managed service. Nothing on disk changes: install later adds airctl's
// drop-in on top of the unit, and uninstall removes it, which leaves the
// unit exactly as its vendor shipped it.
func (m *Module) adopt(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceAdoptParams)
	if err := validate.UnitName(p.Unit); err != nil {
		return nil, err
	}
	if !strings.HasSuffix(p.Unit, ".service") || strings.HasPrefix(p.Unit, "airctl") {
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
	us, err := m.Machine.UnitState(c.Ctx, api.StateUnitsParams{Units: []string{p.Unit}})
	if err != nil {
		return nil, err
	}
	if len(us.Units) != 1 || !us.Units[0].Present {
		return nil, fault.New(fault.NotFound, "unit %s does not exist", p.Unit)
	}
	if err := m.unitUnclaimed(c.Ctx, p.Unit, p.Name); err != nil {
		return nil, err
	}
	next := rec
	next.Origin = svc.OriginAdopted
	next.Spec.Unit.Name = p.Unit
	if next.Spec.Desired.Policy == svc.PolicyAuto {
		next.Spec.Desired.Policy = svc.PolicyApply // auto is for units airctl renders from scratch
	}
	st, err := m.put(c, next, rec.Revision, event{api.EventServiceAdopted, p.Name, p.Unit}, nil, nil)
	if err != nil {
		return nil, err
	}
	return result(st, "unit "+p.Unit+" adopted by "+p.Name+". Run service install to add airctl's drop-in; service uninstall removes it again."), nil
}
