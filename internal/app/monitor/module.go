// Package monitor is the read-only watch over the managed root: it lists
// what lives there (registered vs unregistered), discovers external path
// dependencies and reports each scan's findings to the control plane
// (event monitor.scanned; control/app/monitor keeps them), and runs post-deploy
// health checks. It reports only: none of its
// ports can change the host (archtest forbids Backend, Files, Accounts).
package monitor

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Defaults.
const (
	DefaultEvery    = 10 * time.Minute
	DefaultDebounce = 300 * time.Millisecond
	DefaultWindow   = 10 * time.Second
	MaxWindow       = 120 * time.Second
)

// DefaultLimits bound a full scan.
var DefaultLimits = spi.ScanLimits{MaxDepth: 8, MaxEntries: 200000, Budget: 60 * time.Second}

// Contract declares the module to the composition root.
var Contract = module.Contract{
	Module:   "monitor",
	Owns:     []string{"MonitorRepo"},
	Requires: []module.Name{"service.registry", "notify.notifier"},
	Emits:    []string{"monitor"},
}

// Repo is what the module persists: items and scans.
type Repo = port.MonitorRepo

// Services is what the monitor reads of the service registrations.
type Services interface {
	All(ctx context.Context) ([]machine.Service, error)
	Get(ctx context.Context, name string) (machine.Service, error)
	Resource(ctx context.Context, name string) (access.Resource, error)
}

// Module is the monitor use-case module.
type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Services Services
	Watcher  spi.TreeWatcher
	Scanner  spi.TreeScanner
	Procs    spi.Processes
	// Units lists the host's units (those naming paths below the root).
	Units spi.UnitObserver
	// Observers read a service's object (its unit's state, a
	// container's state and mounts).
	Observers spi.Observers
	Log       *slog.Logger
	Limits    spi.ScanLimits
	// ExtraRoots are optional advanced discovery directories (default empty).
	ExtraRoots []string
	// Every is the full-scan period; Debounce delays an incremental scan
	// after tree events.
	Every    time.Duration
	Debounce time.Duration
	// Sleep waits out a health-check window (tests shorten it).
	Sleep func(ctx context.Context, d time.Duration) error

	scanMu      sync.Mutex // one scan at a time
	stampM      sync.Mutex
	last        int64
	rootsMu     sync.Mutex
	rootsLoaded bool
}

// Ops is the module's operation table (a scan writes only the module's
// own tables: Local).
func (m *Module) Ops() []module.OpDef {
	one := func(ctx context.Context, _ access.Subject, params any) (access.Resource, error) {
		return m.Services.Resource(ctx, params.(*api.MonitorCheckParams).Name)
	}
	admin, none := access.AdminOnly, module.NoResource
	return []module.OpDef{
		{Op: api.OpServiceDiscoveryItems, Class: admin, Effect: module.Read, Resource: none, Handler: m.items},
		{Op: api.OpServiceDiscoveryConfigGet, Class: admin, Effect: module.Read, Resource: none, Handler: m.discoveryConfigGet},
		{Op: api.OpServiceDiscoveryConfigSet, Class: admin, Effect: module.Local, Resource: none, Handler: m.discoveryConfigSet},
		{Op: api.OpServiceMonitorScan, Class: admin, Effect: module.Local, Resource: none, Handler: m.scanOp},
		{Op: api.OpServiceMonitorCheck, Class: access.ServiceOp, Effect: module.Read, Resource: one, Handler: m.check},
		{Op: api.OpServiceMonitorObserve, Class: admin, Effect: module.Read, Resource: none, Handler: m.observePath},
	}
}

// stamp is a strictly increasing unix-millisecond clock, so scan order is
// total even within one millisecond.
func (m *Module) stamp() int64 {
	m.stampM.Lock()
	defer m.stampM.Unlock()
	now := m.Env.Now().UnixMilli()
	if now <= m.last {
		now = m.last + 1
	}
	m.last = now
	return now
}

func (m *Module) limits() spi.ScanLimits {
	l := m.Limits
	if l.MaxDepth == 0 {
		l.MaxDepth = DefaultLimits.MaxDepth
	}
	if l.MaxEntries == 0 {
		l.MaxEntries = DefaultLimits.MaxEntries
	}
	if l.Budget == 0 {
		l.Budget = DefaultLimits.Budget
	}
	return l
}

func (m *Module) log() *slog.Logger {
	if m.Log == nil {
		return slog.Default()
	}
	return m.Log
}

// Run is the background loop: a full scan at start and every Every; tree
// events trigger a debounced incremental scan; an overflow (lost events or
// no watch left) triggers a full scan and a warning.
func (m *Module) Run(ctx context.Context) {
	every, deb := m.Every, m.Debounce
	if every <= 0 {
		every = DefaultEvery
	}
	if deb <= 0 {
		deb = DefaultDebounce
	}
	events, err := m.Watcher.Watch(ctx, m.Env.Layout.Root, 2)
	if err != nil {
		m.log().Error("monitor: tree watch unavailable; periodic scans only", "err", err)
	}
	m.full(ctx)
	tick := time.NewTicker(every)
	defer tick.Stop()
	var debounce <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			m.full(ctx)
		case ev, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			if ev.Op == spi.TreeOverflow {
				m.overflow(ctx)
				continue
			}
			if debounce == nil {
				debounce = time.After(deb)
			}
		case <-debounce:
			debounce = nil
			if _, err := m.Incremental(ctx); err != nil && ctx.Err() == nil {
				m.log().Error("monitor: incremental scan", "err", err)
			}
		}
	}
}

func (m *Module) full(ctx context.Context) {
	if _, err := m.Full(ctx); err != nil && ctx.Err() == nil {
		m.log().Error("monitor: full scan", "err", err)
	}
}
