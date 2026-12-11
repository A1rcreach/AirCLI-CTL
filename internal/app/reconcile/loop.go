package reconcile

import (
	"context"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/domain/reconcile"
)

// Auto corrections per service are rate limited so a unit that keeps
// stopping is reported, not restarted forever.
const (
	autoWindow = 10 * time.Minute
	autoBurst  = 3
	debounce   = 250 * time.Millisecond
)

func (m *Module) triggers() chan struct{} {
	m.once.Do(func() { m.trigger = make(chan struct{}, 1) })
	return m.trigger
}

// Trigger asks for a pass soon (unit signals, desired-state changes);
// triggers arriving while one is pending are merged.
func (m *Module) Trigger() {
	select {
	case m.triggers() <- struct{}{}:
	default:
	}
}

// Run is the convergence loop: pass runs once at start, then every
// interval and after every trigger (debounced), until ctx ends. The
// composition root's pass is Pass plus issuing its corrections.
func (m *Module) Run(ctx context.Context, interval time.Duration, pass func(context.Context)) {
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.triggers():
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

// Pass observes every reconciled service once and persists the drift
// found (drift_state). Only a changed drift fingerprint is news: it
// becomes a reconcile.drift / reconcile.converged event and a
// notification. It returns the corrections the auto policy permits
// (within the rate budget); the caller issues them through the single
// policy entry.
func (m *Module) Pass(ctx context.Context) []Correction {
	subs, _, err := m.snapshot(ctx, nil)
	if err != nil {
		m.logErr("reconcile pass", "err", err)
		return nil
	}
	now := m.Env.Now().Unix()
	var news []change
	err = m.Store.Write(ctx, func(tx Repo) error {
		news = nil
		prev, err := tx.ListDrift()
		if err != nil {
			return err
		}
		known := map[string]dr.State{}
		for _, st := range prev {
			known[st.Service] = st
		}
		for _, s := range subs {
			name := s.rec.Name()
			fp := dr.DriftFingerprint(s.drift)
			old, seen := known[name]
			delete(known, name)
			st := dr.State{Service: name, Fingerprint: fp, Drift: s.drift, Since: old.Since, CheckedAt: now}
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
		return nil
	}
	for _, c := range news {
		m.announce(ctx, c)
	}
	m.mu.Lock()
	if m.hist == nil {
		m.hist, m.suppressed = map[string][]time.Time{}, map[string]bool{}
	}
	m.mu.Unlock()
	var want []Correction
	for _, s := range subs {
		acts := actions(s.drift, dr.PermitAuto)
		if len(acts) == 0 || !m.budget(ctx, s.rec.Name()) {
			continue
		}
		want = append(want, Correction{Service: s.rec.Name(), Actions: acts})
	}
	return want
}

type change struct {
	name  string
	drift []dr.Drift
}

// announce publishes a drift change as an event and a notification for
// the admins (drift text never carries secrets: it is built from the
// contract and observations, not from env values).
func (m *Module) announce(ctx context.Context, c change) {
	d := notify.Draft{Topic: "reconcile.drift", Subject: c.name, Audience: notify.Audience{Kind: notify.Admins},
		DedupeKey: "reconcile.drift:" + c.name}
	if len(c.drift) == 0 {
		m.publish(ctx, "reconcile.converged", c.name, "")
		d.Topic, d.Severity, d.Title, d.DedupeKey = "reconcile.converged", notify.Info, c.name+" converged", "reconcile.converged:"+c.name
	} else {
		sum := dr.Summary(c.drift)
		m.publish(ctx, "reconcile.drift", c.name, sum)
		d.Severity, d.Title, d.Body = severity(c.drift), c.name+" drifted from its desired state", truncate(sum, notify.MaxBody)
	}
	m.Env.Notify(ctx, d)
}

func severity(ds []dr.Drift) notify.Severity {
	for _, d := range ds {
		if d.Risk == dr.RiskHigh {
			return notify.Error
		}
	}
	return notify.Warn
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// budget rate-limits automatic corrections per service: a unit that
// keeps stopping is reported, not restarted forever. It is a safety
// budget, not an authorization: policy decides every correction.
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
			m.publish(ctx, "reconcile.suppressed", name, "auto corrections paused: limit reached within the window")
		}
		return false
	}
	m.hist[name] = append(keep, now)
	m.suppressed[name] = false
	m.mu.Unlock()
	return true
}
