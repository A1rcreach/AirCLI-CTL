package core

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/auditlog"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/system"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Scheduler owns the daemon's startup recovery and background loops.
type Scheduler struct {
	Log       *slog.Logger
	Journal   *journal.Journal
	Events    *system.Events
	Audit     *auditlog.Module
	Units     port.Units
	Watched   func(context.Context) ([]string, error)
	Reconcile *reconcile.Module
	Monitor   *monitor.Module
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
		s.Events.Publish(ctx, "daemon.recovered", "journal", fmt.Sprintf("committed=%d rolled_back=%d failed=%d", len(rep.Committed), len(rep.RolledBack), len(rep.Failed)))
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
}
