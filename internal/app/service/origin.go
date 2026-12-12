package service

import (
	"errors"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// dbOnly runs a DB-only write as a journaled operation.
func (m *Module) dbOnly(c *module.Call, op api.Op, subject string, plan any, check func(Repo) error, commit func(Repo) error) (string, error) {
	o, err := m.Journal.Begin(c.Ctx, string(op), subject, c.Subject.UID, plan, check)
	if err != nil {
		return "", err
	}
	c.OpID = o.ID()
	if err := m.Journal.Commit(c.Ctx, o, commit); err != nil {
		return "", o.Abort(c.Ctx, err)
	}
	return o.ID(), nil
}

func (m *Module) register(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceRegisterParams)
	if p.Note != "" {
		if err := validate.Text(p.Note, "note", 300); err != nil {
			return nil, err
		}
	}
	s := svc.Spec{Name: p.Name, Kind: p.Kind, Backend: svc.BackendKind(p.Backend),
		Run:     svc.RunIdentity{User: p.Run.User, Group: p.Run.Group},
		Unit:    svc.UnitConfig{Name: p.Unit},
		Monitor: svc.MonitorScope{Paths: p.Paths, Ports: p.Ports, Containers: p.Containers, ExternalDeps: p.ExternalDeps}}
	s.Normalize(svc.OriginRegistered, m.Env.Ops())
	if err := m.checkSpec(s, svc.OriginRegistered, nil); err != nil {
		return nil, err
	}
	now := m.Env.Now().Unix()
	rec := svc.Record{Spec: s, Origin: svc.OriginRegistered, Note: p.Note, CreatedAt: now, UpdatedAt: now}
	id, err := m.dbOnly(c, api.OpServiceRegister, p.Name, p, nil, func(tx Repo) error {
		if err := m.unitUnclaimed(tx, p.Unit, p.Name); err != nil {
			return err
		}
		return tx.PutService(rec, 0)
	})
	if errors.Is(err, fault.Conflict) {
		return nil, fault.New(fault.Conflict, "service %s already exists", p.Name)
	}
	if err != nil {
		return nil, err
	}
	m.publish(c.Ctx, api.EventServiceRegistered, p.Name, strings.Join(s.Monitor.Paths, ","))
	return api.OpResult{OpID: id, Message: "service " + p.Name + " registered"}, nil
}

// unitUnclaimed refuses a unit already bound to another service record.
func (m *Module) unitUnclaimed(tx Repo, unit, self string) error {
	if unit == "" {
		return nil
	}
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
	if err := module.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged || rec.Installed {
		return nil, fault.New(fault.Conflict, "adopt needs a created, not yet installed managed service %s (service create first)", p.Name)
	}
	if rec.Kind() != p.Kind {
		return nil, fault.New(fault.Conflict, "service %s has kind %s", p.Name, rec.Kind())
	}
	b, err := m.backend(rec)
	if err != nil {
		return nil, err
	}
	probe := rec.Spec
	probe.Unit.Name = p.Unit
	ob, err := b.Observe(c.Ctx, probe)
	if err != nil {
		return nil, err
	}
	if !ob.Present {
		return nil, fault.New(fault.NotFound, "unit %s does not exist", p.Unit)
	}
	now := m.Env.Now().Unix()
	id, err := m.dbOnly(c, api.OpServiceAdopt, p.Name, p, func(tx Repo) error {
		if err := unchanged(rec)(tx); err != nil {
			return err
		}
		return m.unitUnclaimed(tx, p.Unit, p.Name)
	}, func(tx Repo) error {
		rec.Origin = svc.OriginAdopted
		rec.Spec.Unit.Name = p.Unit
		rec.UpdatedAt = now
		if rec.Spec.Desired.Policy == svc.PolicyAuto {
			rec.Spec.Desired.Policy = svc.PolicyApply // auto is for units airctl renders from scratch
		}
		return tx.PutService(rec, rec.Revision)
	})
	if err != nil {
		return nil, err
	}
	m.publish(c.Ctx, api.EventServiceAdopted, p.Name, p.Unit)
	return api.OpResult{OpID: id, Message: "unit " + p.Unit + " adopted by " + p.Name + ". Run service install to add airctl's drop-in; service uninstall removes it again."}, nil
}
