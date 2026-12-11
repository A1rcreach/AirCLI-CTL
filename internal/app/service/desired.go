package service

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func toAPI(d svc.Desired) api.DesiredState {
	return api.DesiredState{State: d.State, Enabled: d.Enabled, Ports: d.Ports, DependsOn: d.DependsOn, Policy: d.Policy}
}

func fromAPI(d api.DesiredState) svc.Desired {
	return svc.Desired{State: d.State, Enabled: d.Enabled, Ports: d.Ports, DependsOn: d.DependsOn, Policy: d.Policy}
}

// setDesired replaces the desired runtime state. It changes no unit and no
// approval (the desired state is not part of the spec digest); reconcile
// compares against it from the next pass on.
func (m *Module) setDesired(c *kit.Call) (any, error) {
	p := c.Params.(*api.ServiceSetDesiredParams)
	rec, apps, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := kit.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	d := fromAPI(p.Desired)
	if d.Ports == nil {
		d.Ports = []int{}
	}
	if d.DependsOn == nil {
		d.DependsOn = []string{}
	}
	if rec.Origin == svc.OriginRegistered && rec.Unit == "" && d.State != "" {
		return nil, kit.Invalid("service %s has no unit; its desired state cannot be %s", rec.Name, d.State)
	}
	if err := d.Validate(rec.Name, rec.Origin); err != nil {
		return nil, err
	}
	if d.Policy == svc.PolicyAuto && !m.plain(rec, apps) {
		return nil, kit.Denied("policy auto is only for plain managed ops services (ops identity, no exceptions, not kind system)")
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceSetDesired), rec.Name, c.Subject.UID, d, unchanged(rec))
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
	m.publish(c.Ctx, "service.desired", rec.Name, d.State+" policy="+d.Policy)
	return api.OpResult{OpID: op.ID(), Message: "desired state of " + rec.Name + " updated"}, nil
}

// recordIntent stores what an airctl lifecycle command means for the
// desired state, in the commit of that command: start/restart → running,
// stop → stopped, disable → not enabled. Only changes made around airctl
// are drift.
func (m *Module) recordIntent(tx port.Tx, rec svc.Record, which api.Op) error {
	d := rec.Spec.Desired
	switch which {
	case api.OpServiceStart, api.OpServiceRestart:
		d.State = svc.RunRunning
	case api.OpServiceStop:
		d.State = svc.RunStopped
	case api.OpServiceDisable:
		d.Enabled = svc.Bool(false)
	}
	if d.State == rec.Spec.Desired.State && (d.Enabled == rec.Spec.Desired.Enabled ||
		(d.Enabled != nil && rec.Spec.Desired.Enabled != nil && *d.Enabled == *rec.Spec.Desired.Enabled)) {
		return nil
	}
	rec.Spec.Desired = d
	rec.UpdatedAt = m.Env.Now().Unix()
	return tx.PutService(rec, rec.Revision)
}
