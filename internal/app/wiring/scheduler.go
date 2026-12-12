package wiring

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/owned"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Scheduler owns the daemon's startup recovery and background loops.
type Scheduler struct {
	Log       *slog.Logger
	Journal   *journal.Journal
	Events    *event.Bus
	Audit     *audit.Module
	Units     port.UnitObserver
	Watched   func(context.Context) ([]string, error)
	Reconcile *reconcile.Module
	Owned     *owned.Module
	Monitor   *monitor.Module
	Notify    module.Notifier
	// Events published by the scheduler itself (daemon.*).
	Daemon event.Publisher
	// Dispatcher issues the reconciler's corrections (policy + audit).
	Dispatcher *dispatch.Dispatcher
	// Sweeps remove material no record accounts for; they run after
	// recovery, before the first request.
	Sweeps []func(context.Context) error
}

// Recover finishes operations a crash left open. It must run before the
// first request is served.
func (s *Scheduler) Recover(ctx context.Context) error {
	rep, err := s.Journal.Recover(ctx)
	if err != nil {
		return fmt.Errorf("journal recovery: %w", err)
	}
	if len(rep.Committed)+len(rep.RolledBack)+len(rep.Failed) > 0 {
		s.Log.Warn("recovered unfinished operations", "committed", rep.Committed, "rolled_back", rep.RolledBack, "failed", rep.Failed)
		summary := fmt.Sprintf("committed=%d rolled_back=%d failed=%d", len(rep.Committed), len(rep.RolledBack), len(rep.Failed))
		s.Daemon.Publish(ctx, "daemon.recovered", "journal", summary)
		sev := dn.Warn
		if len(rep.Failed) > 0 {
			sev = dn.Error
		}
		s.Notify.Notify(ctx, dn.Draft{Topic: "journal.recovered", Severity: sev, Subject: "journal",
			Title: "unfinished operations recovered at startup", Body: summary, Audience: dn.Audience{Kind: dn.Admins}})
	}
	for _, sweep := range s.Sweeps {
		if err := sweep(ctx); err != nil {
			return fmt.Errorf("startup sweep: %w", err)
		}
	}
	return nil
}

// Start anchors the audit chain and starts the background loops; they stop
// when ctx is cancelled.
func (s *Scheduler) Start(ctx context.Context, reconcileEvery time.Duration) {
	if _, _, err := s.Audit.AnchorNow(ctx); err != nil {
		s.Log.Error("audit anchor", "err", err)
	}
	go s.Audit.Run(ctx, time.Hour)
	go s.Events.WatchUnits(ctx, s.Units, s.Watched)
	go s.Reconcile.Run(ctx, reconcileEvery, s.Pass)
	go s.Owned.Run(ctx, reconcileEvery, func(err error) { s.Log.Error("owned scan", "err", err) })
	go s.Monitor.Run(ctx)
}

// reconciler is the internal subject automatic corrections run as.
var reconciler = access.Internal("reconciler")

// Pass runs one reconcile pass and issues the corrections it wants through
// the dispatcher, so they are policy-checked and audited like any request.
func (s *Scheduler) Pass(ctx context.Context) {
	for _, c := range s.Reconcile.Pass(ctx) {
		p := &api.ReconcileCorrectParams{Name: c.Service, Actions: c.Actions}
		if _, err := s.Dispatcher.Internal(ctx, reconciler, api.OpReconcileCorrect, p); err != nil {
			s.Log.Warn("automatic correction", "service", c.Service, "err", err)
		}
	}
}
