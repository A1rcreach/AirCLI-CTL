package plan

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Placement loop timing: a trigger waits Debounce of quiet before the
// placement runs (later triggers restart the wait and merge into one); a
// failed placement doubles the wait of the next one, from FailBackoff up
// to MaxFailBackoff, so a gateway in a restart loop or a missing
// certificate never makes a retry storm; a success resets it.
const (
	PlacementDebounce = time.Second
	FailBackoff       = 2 * time.Second
	MaxFailBackoff    = 5 * time.Minute
	// WatchRetry is the wait before subscribing again to the unit signals.
	WatchRetry = time.Minute
)

// Run is the placement loop, until ctx ends. A pass places the applied
// sites (Place) when the gateway is active and its main process is not
// the one the last successful placement loaded (a new process runs only
// its startup file). Triggers: the daemon's start (a pass at once), the
// gateway unit becoming active (the systemd D-Bus unit signals,
// UnitObserver.Watch: boot, automatic restart, gateway.restart, an admin's
// start) and Trigger (a referenced certificate installed: placed even for
// the same process). A load changes no unit state, and a reload signal of
// the same process finds its main PID already placed: placement never
// triggers itself.
func (p *Placement) Run(ctx context.Context) {
	events, resubscribe := p.watch(ctx)
	timer := time.NewTimer(0) // the daemon's start
	force := false
	for {
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-resubscribe:
			if events, resubscribe = p.watch(ctx); events != nil {
				timer.Reset(p.wait()) // signals may have been missed meanwhile
			}
		case e, ok := <-events:
			if !ok { // the bus connection went away
				events, resubscribe = nil, time.After(WatchRetry)
				continue
			}
			if e.Kind == port.UnitChanged && e.Unit == p.Spec.Unit && e.ActiveState == "active" {
				timer.Reset(p.wait())
			}
		case <-p.triggers():
			force = true
			timer.Reset(p.wait())
		case <-timer.C:
			p.pass(ctx, force)
			force = false
		}
	}
}

// watch subscribes to the gateway unit's signals; failing, it returns
// when to try again.
func (p *Placement) watch(ctx context.Context) (<-chan port.UnitEvent, <-chan time.Time) {
	events, err := p.Units.Watch(ctx, []string{p.Spec.Unit})
	if err != nil {
		p.logger().Warn("gateway unit not watched", "err", err, "retry_after", WatchRetry)
		return nil, time.After(WatchRetry)
	}
	return events, nil
}

// Trigger asks for a placement soon, even for the process placed last;
// triggers arriving while one is pending are merged. It never blocks.
func (p *Placement) Trigger() {
	select {
	case p.triggers() <- struct{}{}:
	default:
	}
}

func (p *Placement) triggers() chan struct{} {
	p.once.Do(func() { p.trigger = make(chan struct{}, 1) })
	return p.trigger
}

// wait is the delay before the next pass: the debounce, or the backoff
// after failures when longer.
func (p *Placement) wait() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return max(p.debounce(), p.backoff)
}

func (p *Placement) debounce() time.Duration {
	if p.Debounce > 0 {
		return p.Debounce
	}
	return PlacementDebounce
}

// pass places the applied sites when the gateway runs a process not
// placed yet (or force); a failure leaves the stored sites and what the
// gateway runs alone and only lengthens the next wait.
func (p *Placement) pass(ctx context.Context, force bool) {
	st, err := p.Units.Status(ctx, p.Spec.Unit)
	if err != nil || st.ActiveState != "active" {
		return
	}
	p.mu.Lock()
	placed := p.placedPID
	p.mu.Unlock()
	if !force && st.MainPID == placed {
		return
	}
	sites, err := p.Sites()
	if err == nil && sites == nil {
		return // nothing applied yet: the startup file is all there is
	}
	if err == nil {
		err = p.Place(ctx, sites)
	}
	p.mu.Lock()
	first, recovered := err != nil && !p.failing, err == nil && p.failing
	p.failing = err != nil
	if err != nil {
		p.backoff = min(max(2*p.backoff, FailBackoff), MaxFailBackoff)
	} else {
		p.backoff = 0
	}
	retry := p.backoff
	p.mu.Unlock()
	switch {
	case err != nil:
		p.failed(ctx, err, first, retry)
	case recovered:
		p.Events.Publish(ctx, api.EventGatewayPlacementRecovered, p.Spec.Unit, "")
	}
}

// failed reports a failed pass: an event every time, the administrators
// notified only at the first failure of a run (the backoff retries do not
// flood the inbox). Neither carries more than the failure's kind and
// text, which name certificates and paths, never key material.
func (p *Placement) failed(ctx context.Context, err error, first bool, retry time.Duration) {
	p.logger().Error("gateway certificate placement failed; the gateway keeps its configuration", "err", err, "retry_after", retry)
	kind := string(fault.KindOf(err))
	if kind == "" {
		kind = string(fault.Internal)
	}
	p.Events.Publish(ctx, api.EventGatewayPlacementFailed, p.Spec.Unit, kind)
	if first {
		p.Notify.Notify(ctx, notify.Draft{Topic: api.EventGatewayPlacementFailed, Severity: notify.Error, Subject: p.Spec.Unit,
			Title:    "gateway certificate placement failed",
			Body:     fmt.Sprintf("%v; the gateway keeps its current configuration and the placement is retried on the next unit signal or certificate change (backoff up to %s)", err, MaxFailBackoff),
			Audience: notify.Audience{Kind: notify.Admins}})
	}
}

func (p *Placement) logger() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.New(slog.DiscardHandler)
}
