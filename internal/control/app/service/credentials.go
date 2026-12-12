package service

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/secretref"
)

// redeliverOp names a re-delivery in the authorization audit.
const redeliverOp = "service.redeliver"

// Redeliver re-delivers a rotated secret: every re-delivery its rotation
// queued (port.Redelivery) runs, one plan per installed service whose
// credentials reference it — airctl's drop-in rendered on the current
// version, and a restart when the service runs. The queue entry goes in
// the transaction recording the service on the new version, so a
// re-delivery cut short by a crash is resumed (Resume, at start and at
// every Settle). A service already on the current version, no longer
// referencing the secret, or no longer covered by its approval only
// loses its entry (reconcile reports a stale drop-in of the last).
func (m *Module) Redeliver(ctx context.Context, secret string) error {
	return m.resume(ctx, func(r port.Redelivery) bool { return r.Secret == secret })
}

// Resume runs every queued re-delivery.
func (m *Module) Resume(ctx context.Context) error {
	return m.resume(ctx, func(port.Redelivery) bool { return true })
}

func (m *Module) resume(ctx context.Context, want func(port.Redelivery) bool) error {
	var rows []port.Redelivery
	if err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		rows, err = tx.ListRedeliveries()
		return err
	}); err != nil || len(rows) == 0 {
		return err
	}
	recs, apps, err := m.records(ctx)
	if err != nil {
		return err
	}
	ops, _, err := m.ops(ctx)
	if err != nil {
		return err
	}
	byName := map[string]svc.Record{}
	for _, r := range recs {
		byName[r.Name()] = r
	}
	var errs []error
	for _, r := range rows {
		if !want(r) {
			continue
		}
		rec, ok := byName[r.Service]
		if !ok || !rec.Installed || rec.Origin == svc.OriginRegistered || !references(rec.Spec, r.Secret) || approved(rec, apps[rec.Name()], ops) != nil {
			errs = append(errs, m.dequeue(ctx, r))
			continue
		}
		errs = append(errs, m.redeliver(ctx, rec, r))
	}
	return errors.Join(errs...)
}

// dequeue drops a re-delivery that has nothing to do.
func (m *Module) dequeue(ctx context.Context, r port.Redelivery) error {
	return m.Store.Write(ctx, func(tx Repo) error { return tx.DeleteRedelivery(r.Secret, r.Service) })
}

func references(s svc.Spec, secret string) bool {
	for _, c := range s.Credentials {
		if ref, err := secretref.Parse(c.Ref); err == nil && ref.Name == secret {
			return true
		}
	}
	return false
}

func (m *Module) redeliver(ctx context.Context, rec svc.Record, r port.Redelivery) error {
	secret := r.Secret
	art, delivered, err := m.render(ctx, rec.Spec)
	if err != nil {
		return err
	}
	if art.Digest == rec.ArtifactDigest {
		return m.dequeue(ctx, r)
	}
	return m.Internal.Internal(ctx, "secret-rotation", redeliverOp, "secret "+secret+" rotated (service "+rec.Name()+")", func(c *module.Call) error {
		before, err := m.observe(c.Ctx, rec.Name(), false)
		if err != nil {
			return err
		}
		dropin, err := step(api.IntentUnitDropinApply, art.Unit, before.ArtifactDigest, api.UnitDropin{Content: art.Text})
		if err != nil {
			return err
		}
		after := []api.Step{dropin}
		if active(before) {
			after = append(after, api.Step{Intent: api.IntentUnitRestart, Target: art.Unit})
		}
		next := rec
		next.ArtifactDigest = art.Digest
		next.Delivered = delivered
		_, err = m.putDone(c, next, rec.Revision, &r, event{api.EventServiceRedelivered, rec.Name(), secret}, nil, after)
		return err
	})
}
