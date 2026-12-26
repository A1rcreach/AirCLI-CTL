package wiring

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/observe"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/owned"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Scheduler owns the host agent's startup recovery and background loops.
// JITSudoersSweep reclaims host-side JIT drop-ins past their embedded expiry.
type JITSudoersSweep interface {
	SweepExpiredJIT(ctx context.Context, now int64) (int, error)
}

type Scheduler struct {
	Log     *slog.Logger
	Journal *journal.Journal
	Outbox  *outbox.Relay
	Events  *event.Bus
	Audit   *audit.Module
	Units   spi.UnitObserver
	Watched func(context.Context) ([]string, error)
	Owned   *owned.Module
	Monitor *monitor.Module
	Observe *observe.Module
	Notify  module.Notifier
	// JITSudoers reclaims expired host JIT sudoers drop-ins (nil: disabled).
	JITSudoers JITSudoersSweep
	// Now is unix seconds from the injected clock (required when JITSudoers is set).
	Now func() int64
	// Events published by the scheduler itself (daemon.*).
	Daemon event.Publisher

	wg sync.WaitGroup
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
		counts := []string{"committed", strconv.Itoa(len(rep.Committed)), "rolled_back", strconv.Itoa(len(rep.RolledBack)), "failed", strconv.Itoa(len(rep.Failed))}
		s.Daemon.Publish(ctx, api.EventAgentRecovered, "journal", summary)
		sev := api.NotifyWarn
		if len(rep.Failed) > 0 {
			sev = api.NotifyError
		}
		s.Notify.Notify(ctx, api.NotifyDraft{Topic: api.TopicJournalRecovered, Severity: sev, Subject: "journal",
			Title: api.T(api.NotifyTitle(api.TopicJournalRecovered)), Body: api.T(api.NotifyBody(api.TopicJournalRecovered), counts...), Audience: api.NotifyAudience{Kind: api.NotifyAdmins}})
	}
	return nil
}

// Start sends the exec_log to journald and starts the background loops;
// they stop when ctx is cancelled.
func (s *Scheduler) Start(ctx context.Context) {
	s.Flush(ctx)
	spawn := func(fn func()) {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			fn()
		}()
	}
	spawn(func() { s.Audit.Run(ctx, audit.SyncEvery) })
	spawn(func() {
		s.Events.WatchUnits(ctx, s.Units, s.Watched, event.UnitKinds{State: api.EventUnitState, Job: api.EventUnitJob, Files: api.EventUnitFiles})
	})
	spawn(func() {
		s.Owned.Run(ctx, owned.ScanEvery, func(err error) { s.Log.Error("owned scan", "err", err) })
	})
	spawn(func() { s.Monitor.Run(ctx) })
	spawn(func() { s.Observe.Run(ctx, observe.ProbeEvery) })
	s.Observe.Watch(ctx)
	if s.Outbox != nil {
		spawn(func() { s.Outbox.Run(ctx) })
	}
	if s.JITSudoers != nil {
		spawn(func() { s.runJITSudoersSweep(ctx) })
	}
}

const jitSudoersSweepEvery = 30 * time.Second

func (s *Scheduler) runJITSudoersSweep(ctx context.Context) {
	tick := func() {
		if s.Now == nil {
			s.Log.Warn("jit sudoers sweep skipped: clock not configured")
			return
		}
		n, err := s.JITSudoers.SweepExpiredJIT(ctx, s.Now())
		if err != nil && ctx.Err() == nil {
			s.Log.Warn("jit sudoers sweep", "err", err)
		} else if n > 0 {
			s.Log.Info("jit sudoers sweep removed expired drop-ins", "count", n)
		}
	}
	tick()
	t := time.NewTicker(jitSudoersSweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
}

// Wait blocks until all background loops started by Start have returned.
func (s *Scheduler) Wait() { s.wg.Wait() }

// Flush sends the exec_log records journald has not seen (at start and at
// shutdown); a failure only warns: the next sync continues from the same
// position.
func (s *Scheduler) Flush(ctx context.Context) {
	if _, err := s.Audit.Sync(ctx); err != nil {
		s.Log.Warn("exec_log not sent to journald; retried at the next sync", "err", err)
	}
}
