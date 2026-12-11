// Package monitor is the read-only watch over the managed root: it lists
// what lives there (registered vs unregistered), discovers external path
// dependencies, records deduplicated findings and notifies admins of new
// ones, and runs post-deploy health checks. It reports only: none of its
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
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// UnitReader is the read half of port.Units the monitor uses.
type UnitReader interface {
	Status(ctx context.Context, unit string) (port.UnitStatus, error)
	List(ctx context.Context, pattern string) ([]port.UnitListEntry, error)
}

// Defaults.
const (
	DefaultEvery    = 10 * time.Minute
	DefaultDebounce = 300 * time.Millisecond
	DefaultWindow   = 10 * time.Second
	MaxWindow       = 120 * time.Second
)

// DefaultLimits bound a full scan.
var DefaultLimits = port.ScanLimits{MaxDepth: 8, MaxEntries: 200000, Budget: 60 * time.Second}

// Module is the monitor use-case module.
type Module struct {
	Env     module.Env
	Store   port.Store
	Watcher port.TreeWatcher
	Scanner port.TreeScanner
	Procs   port.Processes
	Mounts  port.ContainerMounts
	Units   UnitReader
	Log     *slog.Logger
	Limits  port.ScanLimits
	// Every is the full-scan period; Debounce delays an incremental scan
	// after tree events.
	Every    time.Duration
	Debounce time.Duration
	// Sleep waits out a health-check window (tests shorten it).
	Sleep func(ctx context.Context, d time.Duration) error

	scanMu sync.Mutex // one scan at a time
	stampM sync.Mutex
	last   int64
}

// Defs returns the module's operations.
func (m *Module) Defs() []module.OpDef {
	one := func(_ context.Context, tx port.Tx, _ access.Subject, params any) (access.Resource, error) {
		return module.ServiceResource(tx, params.(*api.MonitorCheckParams).Name, m.Env.Ops())
	}
	return []module.OpDef{
		{Op: api.OpMonitorItems, Resource: module.NoResource, Handler: m.items},
		{Op: api.OpMonitorFindings, Resource: module.NoResource, Handler: m.findings},
		{Op: api.OpMonitorScan, Resource: module.NoResource, Handler: m.scanOp},
		{Op: api.OpMonitorCheck, Resource: one, Handler: m.check},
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

func (m *Module) limits() port.ScanLimits {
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
			if ev.Op == port.TreeOverflow {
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
