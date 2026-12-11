package reconcile

import (
	"context"
	"time"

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

// Run is the convergence loop: one pass at start, then every interval and
// after every trigger (debounced), until ctx ends.
func (m *Module) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		m.Pass(ctx)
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

// Pass observes every reconciled service once: drift changes become
// reconcile.drift / reconcile.converged events, and corrections the auto
// policy permits are executed.
func (m *Module) Pass(ctx context.Context) {
	subs, _, err := m.snapshot(ctx, nil)
	if err != nil {
		m.logErr("reconcile pass", "err", err)
		return
	}
	m.mu.Lock()
	if m.last == nil {
		m.last, m.hist, m.suppressed = map[string]string{}, map[string][]time.Time{}, map[string]bool{}
	}
	present := map[string]bool{}
	type ev struct{ kind, subject, data string }
	var events []ev
	var auto []subject
	for _, s := range subs {
		name := s.rec.Name()
		present[name] = true
		sum := dr.Summary(s.drift)
		prev, seen := m.last[name]
		switch {
		case sum == prev:
		case sum != "":
			events = append(events, ev{"reconcile.drift", name, sum})
		case seen:
			events = append(events, ev{"reconcile.converged", name, ""})
		}
		m.last[name] = sum
		if len(actions(s.drift, dr.PermitAuto)) > 0 {
			auto = append(auto, s)
		}
	}
	for name := range m.last {
		if !present[name] {
			delete(m.last, name)
		}
	}
	m.mu.Unlock()
	for _, e := range events {
		m.publish(ctx, e.kind, e.subject, e.data)
	}
	for _, s := range auto {
		if m.Correct == nil || !m.budget(ctx, s.rec.Name()) {
			continue
		}
		if err := m.Correct(ctx, s.rec.Name(), actions(s.drift, dr.PermitAuto)); err != nil {
			m.logErr("auto correction", "service", s.rec.Name(), "err", err)
		}
	}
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
