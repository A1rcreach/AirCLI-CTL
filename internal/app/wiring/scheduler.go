package wiring

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/system"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Scheduler owns the daemon's startup recovery and background loops.
type Scheduler struct {
	Log       *slog.Logger
	Journal   *journal.Journal
	Events    *system.Events
	Audit     *audit.Module
	Units     port.Units
	Watched   func(context.Context) ([]string, error)
	Reconcile *reconcile.Module
	Monitor   *monitor.Module
	Notify    *notify.Module
	Notifier  module.Notifier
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
		s.Events.Publish(ctx, "daemon.recovered", "journal", summary)
		sev := dn.Warn
		if len(rep.Failed) > 0 {
			sev = dn.Error
		}
		s.Notifier.Notify(ctx, dn.Draft{Topic: "journal.recovered", Severity: sev, Subject: "journal",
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
	go s.Reconcile.Run(ctx, reconcileEvery)
	go s.Monitor.Run(ctx)
	go s.Notify.Run(ctx)
}
