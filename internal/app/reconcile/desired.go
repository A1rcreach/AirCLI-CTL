package reconcile

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func (m *Module) desiredResource(_ context.Context, tx port.Tx, _ access.Subject, params any) (access.Resource, error) {
	return module.ServiceResource(tx, params.(*api.ServiceSetDesiredParams).Name, m.Env.Ops())
}

// setDesired implements service.set_desired: it replaces the desired
// runtime state the loop converges to. It changes no artifact and runs
// nothing; the next pass (triggered by the service.desired event) reports
// or corrects the difference.
func (m *Module) setDesired(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceSetDesiredParams)
	var rec svc.Record
	var kinds []string
	err := m.Store.Read(c.Ctx, func(tx port.Tx) error {
		var err error
		if rec, err = tx.GetService(p.Name); err != nil {
			if errors.Is(err, fault.NotFound) {
				return fault.New(fault.NotFound, "service %s is not registered", p.Name)
			}
			return err
		}
		kinds, err = approvalKinds(tx, p.Name)
		return err
	})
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
	if d.Policy == svc.PolicyAuto && !svc.Classify(rec, kinds, m.Env.Ops()).Plain {
		return nil, fault.New(fault.Invalid, "policy auto is only for plain managed services (ops identity, strict hardening, no exceptions, not kind system)")
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceSetDesired), rec.Name(), c.Subject.UID, d, func(tx port.Tx) error {
		cur, err := tx.GetService(rec.Name())
		if err != nil {
			return err
		}
		if cur.Revision != rec.Revision {
			return fault.New(fault.Conflict, "service %s changed concurrently", rec.Name())
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	err = op.Commit(c.Ctx, func(tx port.Tx) error {
		rec.Spec.Desired = d
		rec.UpdatedAt = m.Env.Now().Unix()
		return tx.PutService(rec, rec.Revision)
	})
	if err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	m.publish(c.Ctx, "service.desired", rec.Name(), d.State+" policy="+d.Policy)
	return api.OpResult{OpID: op.ID(), Message: "desired state of " + rec.Name() + " updated"}, nil
}

func approvalKinds(tx port.Tx, name string) ([]string, error) {
	var out []string
	for _, k := range []string{svc.ApprovalRunAs, svc.ApprovalSandbox} {
		if _, err := tx.GetApproval(name, k); err == nil {
			out = append(out, k)
		} else if !errors.Is(err, fault.NotFound) {
			return nil, err
		}
	}
	return out, nil
}
