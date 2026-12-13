package wiring

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/owned"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/plan"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Scheduler owns the daemon's startup recovery and background loops.
type Scheduler struct {
	Log     *slog.Logger
	Journal *journal.Journal
	Events  *event.Bus
	Audit   *audit.Module
	Units   port.UnitObserver
	Watched func(context.Context) ([]string, error)
	Owned   *owned.Module
	Monitor *monitor.Module
	Notify  module.Notifier
	// Placement places the gateway's certificates and loads its sites
	// (nil: no gateway configured).
	Placement *plan.Placement
	// Events published by the scheduler itself (daemon.*).
	Daemon event.Publisher
}

// Recover finishes operations a crash left open. It must run before the
// first request is served.
func (s *Scheduler) Recover(ctx context.Context) error {
	rep, err := s.Journal.Recover(ctx)
	if err != nil {
		return fmt.Errorf("journal recovery: %w", err)
	}
	// requests a crash left without a result, settled from the journal
	if n, err := s.Audit.Settle(ctx); err != nil {
		return fmt.Errorf("exec_log settle: %w", err)
	} else if n > 0 {
		s.Log.Warn("settled interrupted requests", "count", n)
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
	return nil
}

// Start sends the exec_log to journald and starts the background loops;
// they stop when ctx is cancelled.
func (s *Scheduler) Start(ctx context.Context) {
	s.Flush(ctx)
	go s.Audit.Run(ctx, audit.SyncEvery)
	go s.Events.WatchUnits(ctx, s.Units, s.Watched, event.UnitKinds{State: api.EventUnitState, Job: api.EventUnitJob, Files: api.EventUnitFiles})
	go s.Owned.Run(ctx, owned.ScanEvery, func(err error) { s.Log.Error("owned scan", "err", err) })
	go s.Monitor.Run(ctx)
	if s.Placement != nil {
		go s.Placement.Run(ctx)
	}
}

// Flush sends the exec_log records journald has not seen (at start and at
// shutdown); a failure only warns: the next sync continues from the same
// position.
func (s *Scheduler) Flush(ctx context.Context) {
	if _, err := s.Audit.Sync(ctx); err != nil {
		s.Log.Warn("exec_log not sent to journald; retried at the next sync", "err", err)
	}
}
