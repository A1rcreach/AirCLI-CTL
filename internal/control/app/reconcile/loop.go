package reconcile

import (
	"context"
	"encoding/json"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
)

// Auto corrections per service are rate limited so a unit that keeps
// stopping is reported, not restarted forever.
const (
	autoWindow = 10 * time.Minute
	autoBurst  = 3
	debounce   = 250 * time.Millisecond
)

// TriggerKinds are the host agent events that ask for a pass (through the
// feed, control/app/feed): unit state and unit file changes, a changed
// runtime object, drift of an owned object and a committed plan.
var TriggerKinds = []string{api.EventUnitState, api.EventUnitJob, api.EventUnitFiles, api.EventRuntimeObjectChanged, api.EventManagedFileDrifted,
	api.EventPlanApplied}

// BusinessKinds are the control service's own business events that ask for a
// pass (subscribed on the merged stream, control/app/events, by the
// wiring): the service record changes that move the desired state or the
// expected facts.
var BusinessKinds = []string{api.EventServiceCreated, api.EventServiceDesiredStateChanged, api.EventServiceInstalled, api.EventServiceUninstalled,
	api.EventServiceRegistered, api.EventServiceAdopted, api.EventServiceUpdated, api.EventServiceDeleted, api.EventServiceStarted,
	api.EventServiceStopped, api.EventServiceRestarted, api.EventServiceEnabled, api.EventServiceDisabled,
	api.EventServiceRunAsGranted, api.EventServiceRunAsRevoked, api.EventServiceSandboxGranted,
	api.EventServiceSandboxRevoked, api.EventServiceRedelivered}

// Kinds are the event kinds a pass is triggered by (control/app/feed).
func (m *Module) Kinds() []string { return TriggerKinds }

func (m *Module) triggers() chan struct{} {
	m.once.Do(func() { m.trigger = make(chan struct{}, 1) })
	return m.trigger
}

// Trigger asks for a pass soon; triggers arriving while one is pending
// are merged. Repeating a trigger changes nothing (a pass announces only
// a changed drift), so the event handlers calling it are idempotent.
func (m *Module) Trigger() {
	select {
	case m.triggers() <- struct{}{}:
	default:
	}
}

// Run is the convergence loop: a pass at start, after every trigger
// (debounced) and when the fallback period passes without one, until ctx
// ends. The period is the setting reconcile.fallback_seconds, read before
// every wait, so a change is in force from the next wait on.
func (m *Module) Run(ctx context.Context) {
	for {
		m.Pass(ctx)
		t := time.NewTimer(m.fallback(ctx))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-m.triggers():
			t.Stop()
			select {
			case <-ctx.Done():
				return
			case <-time.After(debounce):
			}
			select {
			case <-m.triggers():
			default:
			}
		}
	}
}

// fallback is the configured period (the default when it cannot be read).
func (m *Module) fallback(ctx context.Context) time.Duration {
	v, err := setting.IntValue(m.Settings().Default(FallbackSeconds))
	if err != nil {
		m.logErr("reconcile fallback default", "err", err)
		v = 60
	}
	if m.Values != nil {
		got, err := m.Values.Int(ctx, FallbackSeconds)
		if err != nil {
			m.logErr("reconcile fallback setting", "err", err)
		} else {
			v = got
		}
	}
	return time.Duration(v) * time.Second
}

// Pass observes every reconciled service once, persists the drift found
// and the runtime phase observed (reconcile_drift), announces a phase
// that differs from the last pass's (service.phase_changed), announces
// only a changed drift fingerprint
// (service.drifted / service.converged event and notification) and
// issues the corrections the auto policy permits within the rate budget.
func (m *Module) Pass(ctx context.Context) {
	m.pass.Lock()
	defer m.pass.Unlock()
	subs, err := m.snapshot(ctx, nil)
	if err != nil {
		m.logErr("reconcile pass", "err", err)
		return
	}
	now := m.Env.Now().Unix()
	var news []change
	var phases []phaseChange
	err = m.Store.Write(ctx, func(tx Repo) error {
		news, phases = nil, nil
		prev, err := tx.ListDrift()
		if err != nil {
			return err
		}
		known := map[string]dr.State{}
		for _, st := range prev {
			known[st.Service] = st
		}
		for _, s := range subs {
			name := s.rec.Name
			fp := dr.DriftFingerprint(s.drift)
			old, seen := known[name]
			delete(known, name)
			st := dr.State{Service: name, Fingerprint: fp, Drift: s.drift, Since: old.Since, CheckedAt: now, Phase: s.phase, PhaseSince: old.PhaseSince}
			if !seen || old.Phase != s.phase {
				st.PhaseSince = now
				if seen {
					phases = append(phases, phaseChange{name: name, change: api.ServicePhaseChange{Phase: s.phase, Previous: old.Phase}})
				}
			}
			if !seen || old.Fingerprint != fp {
				st.Since = now
				if fp != "" || (seen && old.Fingerprint != "") {
					news = append(news, change{name: name, drift: s.drift})
				}
			}
			if err := tx.PutDrift(st); err != nil {
				return err
			}
		}
		for name := range known { // no longer reconciled
			if err := tx.DeleteDrift(name); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		m.logErr("reconcile pass", "err", err)
		return
	}
	for _, c := range phases {
		b, _ := json.Marshal(c.change)
		m.publish(ctx, api.EventServicePhaseChanged, c.name, string(b))
	}
	for _, c := range news {
		m.announce(ctx, c)
	}
	m.mu.Lock()
	if m.hist == nil {
		m.hist, m.suppressed = map[string][]time.Time{}, map[string]bool{}
	}
	m.mu.Unlock()
	for _, s := range subs {
		acts := actions(s.drift, dr.PermitAuto)
		if len(acts) == 0 || !m.budget(ctx, s.rec.Name) {
			continue
		}
		// a fresh request id: the correction is decided again from a fresh
		// observation every pass (converged: nothing to do), so a rerun after
		// a crash cannot repeat it, and a deterministic id would block the
		// retry of a correction that rolled back or did not converge
		err := module.Internal(ctx, m.Requests, module.InternalCaller(module.ReconcilePrincipal), m.Env.IDs.New(), api.OpReconcileCorrect,
			api.ReconcileCorrectParams{Service: s.rec.Name, Actions: acts})
		if err != nil && m.Log != nil {
			m.Log.Warn("automatic correction", "service", s.rec.Name, "err", err)
		}
	}
}

// phaseChange is a service whose runtime phase differs from the last
// pass's (api.EventServicePhaseChanged).
type phaseChange struct {
	name   string
	change api.ServicePhaseChange
}

type change struct {
	name  string
	drift []dr.Drift
}

// announce publishes a drift change as an event and a notification for
// the admins (drift text never carries secrets: it is built from the
// contract and machine facts, not from env values).
func (m *Module) announce(ctx context.Context, c change) {
	d := dn.Draft{Topic: api.EventServiceDrifted, Subject: c.name, Audience: dn.Audience{Kind: dn.Admins},
		DedupeKey: "service.drifted:" + c.name}
	if len(c.drift) == 0 {
		m.publish(ctx, api.EventServiceConverged, c.name, "")
		d.Topic, d.Severity, d.Title, d.DedupeKey = api.EventServiceConverged, dn.Info, dn.T(api.NotifyTitle(api.EventServiceConverged), "service", c.name), "service.converged:"+c.name
	} else {
		sum := dr.Summary(c.drift)
		m.publish(ctx, api.EventServiceDrifted, c.name, sum)
		d.Severity, d.Title, d.Body = severity(c.drift), dn.T(api.NotifyTitle(api.EventServiceDrifted), "service", c.name), dn.T(api.NotifyBody(api.EventServiceDrifted), "drift", truncate(sum, dn.MaxArg))
	}
	if m.Notifier != nil {
		if err := m.Notifier.Emit(ctx, dn.SignalFromDraft(d, "")); err != nil {
			m.logErr("reconcile notification", "service", c.name, "err", err)
		}
	}
}

func severity(ds []dr.Drift) dn.Severity {
	for _, d := range ds {
		if d.Risk == dr.RiskHigh {
			return dn.Error
		}
	}
	return dn.Warn
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// budget rate-limits automatic corrections per service. It is a safety
// budget, not an authorization: the auto policy decides every correction.
func (m *Module) budget(ctx context.Context, name string) bool {
	now := m.Env.Now()
	m.mu.Lock()
	var keep []time.Time
	for _, t := range m.hist[name] {
		if now.Sub(t) < autoWindow {
			keep = append(keep, t)
		}
	}
	if len(keep) >= autoBurst {
		m.hist[name] = keep
		first := !m.suppressed[name]
		m.suppressed[name] = true
		m.mu.Unlock()
		if first {
			m.publish(ctx, api.EventServiceCorrectionSuppressed, name, "auto corrections paused: limit reached within the window")
		}
		return false
	}
	m.hist[name] = append(keep, now)
	m.suppressed[name] = false
	m.mu.Unlock()
	return true
}
