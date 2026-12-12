package service

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/secretref"
)

// redeliverOp names a re-delivery in the authorization audit.
const redeliverOp = "service.redeliver"

// Redeliver re-delivers a rotated secret: every installed service whose
// credentials reference it gets airctl's drop-in rendered on the current
// version (and a restart when it runs), one plan per service. It runs
// after the rotation committed, so it is not atomic with it: until it
// ran, the service keeps the old version (kept, retiring, until pruned)
// and reconcile reports the drop-in rendered on it as drift. A service
// already on the current version is skipped, so a repeat changes nothing.
func (m *Module) Redeliver(ctx context.Context, secret string) error {
	recs, apps, err := m.records(ctx)
	if err != nil {
		return err
	}
	ops, _, err := m.ops(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, rec := range recs {
		if !rec.Installed || rec.Origin == svc.OriginRegistered || !references(rec.Spec, secret) {
			continue
		}
		// an exception no longer covered by its approval is not
		// re-delivered: reconcile keeps reporting the stale drop-in until
		// an admin approves again and installs
		if approved(rec, apps[rec.Name()], ops) != nil {
			continue
		}
		errs = append(errs, m.redeliver(ctx, rec, secret))
	}
	return errors.Join(errs...)
}

func references(s svc.Spec, secret string) bool {
	for _, c := range s.Credentials {
		if ref, err := secretref.Parse(c.Ref); err == nil && ref.Name == secret {
			return true
		}
	}
	return false
}

func (m *Module) redeliver(ctx context.Context, rec svc.Record, secret string) error {
	art, delivered, err := m.render(ctx, rec.Spec)
	if err != nil {
		return err
	}
	if art.Digest == rec.ArtifactDigest {
		return nil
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
		_, err = m.put(c, next, rec.Revision, event{api.EventServiceRedelivered, rec.Name(), secret}, nil, after)
		return err
	})
}
