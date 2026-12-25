package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/secretref"
)

// RedeliverEvery is the fallback period of the re-delivery loop: a queued
// re-delivery that failed is retried at the latest this long after.
const RedeliverEvery = 5 * time.Minute

// The re-delivery of rotated secrets: a rotation queues one entry per
// bound service (port.Redelivery) in its own write transaction and wakes
// the loop (Wake) after it committed; the loop (Run) runs every queued
// entry as its own request — service.redeliver as system:secret-rotation
// through the dispatcher — never inside the rotation's request. Each
// renders airctl's drop-in on the current version, in one plan with a
// restart when the service runs; the entry goes in the transaction
// recording the service on the new version, so one cut short by a crash
// stays queued. A service already on the current version, no longer
// referencing the secret, or no longer covered by its grant only loses
// its entry (reconcile reports a stale drop-in of the last).

func (m *Module) wakes() chan struct{} {
	m.once.Do(func() { m.wake = make(chan struct{}, 1) })
	return m.wake
}

// Wake asks the loop for a pass soon (a rotation committed, or the
// settlement of the previous run finished); wakes arriving while one is
// pending are merged. It never blocks and never runs a request itself.
func (m *Module) Wake() {
	select {
	case m.wakes() <- struct{}{}:
	default:
	}
}

// Run is the re-delivery loop: a pass of every queued re-delivery
// (Resume) after every wake and when RedeliverEvery passes without one,
// until ctx ends. Its context is the loop's, carrying no request.
func (m *Module) Run(ctx context.Context) {
	for {
		t := time.NewTimer(RedeliverEvery)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-m.wakes():
			t.Stop()
		}
		_ = m.Resume(ctx) // a failed entry stays queued for the next pass
	}
}

// Resume runs every queued re-delivery, each as its own request.
func (m *Module) Resume(ctx context.Context) error {
	return m.resume(ctx, func(port.Redelivery) bool { return true })
}

func (m *Module) resume(ctx context.Context, want func(port.Redelivery) bool) error {
	var rows []port.Redelivery
	if err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		rows, err = tx.ListRedeliveries()
		return err
	}); err != nil {
		return err
	}
	var errs []error
	for _, r := range rows {
		if !want(r) {
			continue
		}
		err := m.redeliverAs(ctx, r)
		if err != nil {
			m.failed(ctx, r, err)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// redeliverAs runs one queued re-delivery as its own request.
func (m *Module) redeliverAs(ctx context.Context, r port.Redelivery) error {
	// a fresh request id: the request decides again from the record and
	// the rendered drop-in (already on the current version: only the
	// entry goes), so a rerun after a crash repeats nothing, and a
	// deterministic id would block the retry of a plan that rolled back
	return module.Internal(ctx, m.Requests, module.InternalCaller(module.RotationPrincipal), m.Env.IDs.New(), api.OpServiceRedeliver,
		api.ServiceRedeliverParams{Service: r.Service, Secret: r.Secret})
}

// redelivery is the event data of a re-delivery: the secret and version.
func redelivery(r port.Redelivery) string {
	return fmt.Sprintf("secret %s version %d", r.Secret, r.Version)
}

// failed reports a failed re-delivery after its request: a
// service.redeliver_failed event every time, and the admins are notified
// once per service, secret and version (the entry stays queued).
func (m *Module) failed(ctx context.Context, r port.Redelivery, err error) {
	code := module.APIError(err).Code
	m.Events.Publish(ctx, api.EventServiceRedeliveryFailed, r.Service, redelivery(r)+": "+string(code))
	if m.Notifier == nil {
		return
	}
	_ = m.Notifier.Emit(ctx, dn.SignalFromDraft(dn.Draft{Topic: api.EventServiceRedeliveryFailed, Severity: dn.Warn, Subject: r.Service,
		Title:    dn.T(api.NotifyTitle(api.EventServiceRedeliveryFailed), "secret", r.Secret, "version", fmt.Sprint(r.Version), "service", r.Service),
		Body:     dn.T(api.NotifyBody(api.EventServiceRedeliveryFailed), "error", err.Error(), "every", api.DurationArg(RedeliverEvery)),
		Audience: dn.Audience{Kind: dn.Admins}}, fmt.Sprintf("secret-redeliver-failed:%s:%s:%d", r.Service, r.Secret, r.Version)))
}

// redeliverOne implements service.redeliver (the rotation's principal
// only): the queued entry's service gets the drop-in rendered on the
// secret's current version in one plan, or, with nothing to do (not
// installed, registered, no longer referencing the secret, no longer
// granted, already current), only loses the entry.
func (m *Module) redeliverOne(c module.TypedCall[api.ServiceRedeliverParams]) (any, error) {
	p := c.Params
	var rows []port.Redelivery
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		rows, err = tx.ListRedeliveries()
		return err
	}); err != nil {
		return nil, err
	}
	i := slices.IndexFunc(rows, func(r port.Redelivery) bool { return r.Service == p.Service && r.Secret == p.Secret })
	if i < 0 {
		return nil, fault.User(fault.NotFound, "err.detail.service.re_delivery_secret_service_queued", map[string]string{"secret": fmt.Sprint(p.Secret), "service": fmt.Sprint(p.Service)}, "no re-delivery of secret %s to service %s is queued", p.Secret, p.Service)
	}
	r := rows[i]
	recs, apps, err := m.records(c.Ctx)
	if err != nil {
		return nil, err
	}
	ops, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	ri := slices.IndexFunc(recs, func(x svc.Record) bool { return x.Name() == r.Service })
	if ri < 0 {
		return m.drop(c.Call, r)
	}
	rec := recs[ri]
	if !rec.Installed || rec.Origin == svc.OriginRegistered || !references(rec.Spec, r.Secret) || granted(rec, apps[rec.Name()], ops) != nil {
		return m.drop(c.Call, r)
	}
	return m.redeliver(c.Call, rec, r)
}

// drop answers a re-delivery with nothing to do: its entry goes.
func (m *Module) drop(c *module.Call, r port.Redelivery) (any, error) {
	if err := m.dequeue(c.Ctx, r); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.service.redeliver_none", "service", r.Service, "secret", r.Secret)}, nil
}

// dequeue drops a re-delivery that has nothing to do.
func (m *Module) dequeue(ctx context.Context, r port.Redelivery) error {
	return m.Store.Write(ctx, func(tx Repo) error { return tx.DeleteRedelivery(r) })
}

func references(s svc.Spec, secret string) bool {
	for _, c := range s.Credentials() {
		if ref, err := secretref.Parse(c.Ref); err == nil && ref.Name == secret {
			return true
		}
	}
	return false
}

func (m *Module) redeliver(c *module.Call, rec svc.Record, r port.Redelivery) (any, error) {
	secret := r.Secret
	art, delivered, err := m.render(c.Ctx, rec.Spec)
	if err != nil {
		return nil, err
	}
	if art.Digest == rec.ArtifactDigest {
		return m.drop(c, r)
	}
	err = func() error {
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
			after = append(after, api.Step{Intent: api.IntentServiceRestart, Target: rec.Name()})
		}
		next := rec
		next.ArtifactDigest = art.Digest
		next.Delivered = delivered
		cv := m.sanitizedUnitVersion(rec.Name(), art.Unit, art.Text, api.ConfigSourceApply, c.Caller.User, "credential redeliver")
		_, err = m.putWithVersion(c, next, rec.Revision, &r, &cv, nil, "", event{api.EventServiceRedelivered, rec.Name(), redelivery(r)}, nil, after)
		return err
	}()
	if err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.service.redelivered", "secret", secret, "service", rec.Name())}, nil
}
