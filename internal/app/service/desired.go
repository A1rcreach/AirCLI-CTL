package service

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// setDesired implements service.set_desired: it replaces the desired
// runtime state the loop converges to. It changes no artifact and runs
// nothing; reconcile's next pass (triggered by the service.desired event)
// reports or corrects the difference.
func (m *Module) setDesired(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceSetDesiredParams)
	rec, apps, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := module.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	d := svc.Desired{State: p.Desired.State, Enabled: p.Desired.Enabled, Policy: p.Desired.Policy}
	if rec.Origin == svc.OriginRegistered && rec.UnitName() == "" && d.State != "" {
		return nil, fault.New(fault.Invalid, "service %s has no unit; its desired state cannot be %s", rec.Name(), d.State)
	}
	if err := d.Validate(rec.Origin); err != nil {
		return nil, err
	}
	if d.Policy == svc.PolicyAuto && !m.plain(rec, apps) {
		return nil, fault.New(fault.Invalid, "policy auto is only for plain managed services (ops identity, strict hardening, no exceptions, not kind system)")
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceSetDesired), rec.Name(), c.Subject.UID, d, unchanged(rec))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	err = m.Journal.Commit(c.Ctx, op, func(tx Repo) error {
		rec.Spec.Desired = d
		rec.UpdatedAt = m.Env.Now().Unix()
		return tx.PutService(rec, rec.Revision)
	})
	if err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	m.publish(c.Ctx, api.EventServiceDesired, rec.Name(), d.State+" policy="+d.Policy)
	return api.OpResult{OpID: op.ID(), Message: "desired state of " + rec.Name() + " updated"}, nil
}
