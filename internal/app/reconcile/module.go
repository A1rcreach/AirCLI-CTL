// Package reconcile is the desired-vs-actual use case: it observes every
// reconciled service through the ports (systemd over D-Bus, /proc, unit
// files), compares with the pure domain/reconcile.Diff, offers plans bound
// to the observed state (reconcile.plan / reconcile.apply), and runs the
// convergence loop (periodic and signal-triggered) that reports drift and
// applies the corrections the auto policy permits.
package reconcile

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
)

// Module is the reconcile use-case module.
type Module struct {
	Env        kit.Env
	Store      ports.Store
	Journal    *journal.Journal
	Units      ports.Units
	UnitFiles  ports.UnitFiles
	Accounts   ports.Accounts
	Procs      ports.Processes
	Containers ports.Containers
	Log        *slog.Logger
	// PlanTTL is how long an admin's plan can be applied (default 15m).
	PlanTTL time.Duration

	mu         sync.Mutex
	plans      map[string]storedPlan
	last       map[string]string      // service → last reported drift summary
	hist       map[string][]time.Time // service → recent auto corrections
	suppressed map[string]bool

	once    sync.Once
	trigger chan struct{}
}

// Handlers returns the module's operations.
func (m *Module) Handlers() kit.Handlers {
	return kit.Handlers{
		api.OpReconcilePlan:  m.plan,
		api.OpReconcileApply: m.apply,
	}
}

// Recoverers: an unfinished correction is rolled back (its undo restores
// the unit state observed before); the next pass re-plans.
func (m *Module) Recoverers() map[string]journal.Recoverer {
	return map[string]journal.Recoverer{string(api.OpReconcileApply): {}}
}

func (m *Module) publish(ctx context.Context, kind, subject, data string) {
	if m.Env.Events != nil {
		m.Env.Events.Publish(ctx, kind, subject, data)
	}
}

func (m *Module) logErr(msg string, args ...any) {
	if m.Log != nil {
		m.Log.Error(msg, args...)
	}
}
