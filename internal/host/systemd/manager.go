// Package systemdbus implements spi.Units on the systemd bus primitive
// (adapter/sys/dbusx): it translates bus types into port types and bus
// failures into API error codes. It never runs a command.
package systemd

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/dbusx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// mapErr turns a bus failure into an error of the matching kind.
func mapErr(err error) error {
	var ue *dbusx.UnitError
	if !errors.As(err, &ue) {
		return err
	}
	switch ue.Kind {
	case dbusx.NotFound:
		return fault.User(fault.NotFound, "err.detail.systemd.systemd", map[string]string{"detail": ue.Msg}, "%s", ue.Msg)
	case dbusx.Denied:
		return fault.User(fault.Denied, "err.detail.systemd.systemd", map[string]string{"detail": ue.Msg}, "%s", ue.Msg)
	}
	return fault.User(fault.ServiceFailed, "err.detail.systemd.systemd", map[string]string{"detail": ue.Msg}, "%s", ue.Msg)
}

// Manager is spi.Units over a systemd bus connection. When the bus
// drops the connection (dbus-daemon restart) the next call reconnects,
// with bounded retries; read-only calls that fail because the
// connection dropped mid-call are retried on the new connection, calls
// that change units are not (the job may already have been queued).
type Manager struct {
	addr string

	mu sync.Mutex
	c  *dbusx.Conn
}

var _ spi.Units = (*Manager)(nil)

// redial bounds reconnecting: 4 tries over about 1.5 s.
var redial = resilience.Policy{Attempts: 4, Base: 100 * time.Millisecond, Max: time.Second}

// Dial connects to the bus at addr ("" = system bus).
func Dial(addr string) (*Manager, error) {
	c, err := dbusx.Dial(addr)
	if err != nil {
		return nil, mapErr(err)
	}
	return &Manager{addr: addr, c: c}, nil
}

// Close closes the connection.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.c.Close()
}

// live returns a connected bus connection, reconnecting if the bus
// dropped the previous one.
func (m *Manager) live(ctx context.Context) (*dbusx.Conn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.c.Connected() {
		return m.c, nil
	}
	err := resilience.Do(ctx, redial, func(error) bool { return true }, func() error {
		c, err := dbusx.Dial(m.addr)
		if err == nil {
			_ = m.c.Close()
			m.c = c
		}
		return err
	})
	if err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.systemd.reconnect_to_systemd", nil, "reconnect to systemd: %w", err)
	}
	return m.c, nil
}

// call runs one bus call on a live connection. idempotent calls are
// retried (bounded) when the connection dropped during the call.
func (m *Manager) call(ctx context.Context, idempotent bool, fn func(*dbusx.Conn) error) error {
	attempts := 1
	if idempotent {
		attempts = redial.Attempts
	}
	var c *dbusx.Conn
	return resilience.Do(ctx, resilience.Policy{Attempts: attempts, Base: redial.Base, Max: redial.Max},
		func(error) bool { return c != nil && !c.Connected() },
		func() error {
			var err error
			if c, err = m.live(ctx); err != nil {
				c = nil
				return err
			}
			return fn(c)
		})
}

func job(r dbusx.JobResult, err error) (spi.JobResult, error) {
	return spi.JobResult(r), mapErr(err)
}

// DaemonReload re-reads unit files (Manager.Reload).
func (m *Manager) DaemonReload(ctx context.Context) error {
	return mapErr(m.call(ctx, true, func(c *dbusx.Conn) error { return c.Reload(ctx) }))
}

// Start starts a unit and waits for the job.
func (m *Manager) Start(ctx context.Context, unit string) (spi.JobResult, error) {
	var r dbusx.JobResult
	err := m.call(ctx, false, func(c *dbusx.Conn) (err error) { r, err = c.Start(ctx, unit); return err })
	return job(r, err)
}

// Stop stops a unit and waits for the job.
func (m *Manager) Stop(ctx context.Context, unit string) (spi.JobResult, error) {
	var r dbusx.JobResult
	err := m.call(ctx, false, func(c *dbusx.Conn) (err error) { r, err = c.Stop(ctx, unit); return err })
	return job(r, err)
}

// Restart restarts a unit and waits for the job.
func (m *Manager) Restart(ctx context.Context, unit string) (spi.JobResult, error) {
	var r dbusx.JobResult
	err := m.call(ctx, false, func(c *dbusx.Conn) (err error) { r, err = c.Restart(ctx, unit); return err })
	return job(r, err)
}

// Reload reloads a unit and waits for the job.
func (m *Manager) Reload(ctx context.Context, unit string) (spi.JobResult, error) {
	var r dbusx.JobResult
	err := m.call(ctx, false, func(c *dbusx.Conn) (err error) { r, err = c.ReloadUnit(ctx, unit); return err })
	return job(r, err)
}

// ReloadOrRestart reloads or restarts a unit and waits for the job.
func (m *Manager) ReloadOrRestart(ctx context.Context, unit string) (spi.JobResult, error) {
	var r dbusx.JobResult
	err := m.call(ctx, false, func(c *dbusx.Conn) (err error) { r, err = c.ReloadOrRestart(ctx, unit); return err })
	return job(r, err)
}

// Enable enables a unit file and reloads.
func (m *Manager) Enable(ctx context.Context, unit string) error {
	return mapErr(m.call(ctx, false, func(c *dbusx.Conn) error { return c.Enable(ctx, unit) }))
}

// Disable disables a unit file and reloads.
func (m *Manager) Disable(ctx context.Context, unit string) error {
	return mapErr(m.call(ctx, false, func(c *dbusx.Conn) error { return c.Disable(ctx, unit) }))
}

// Status returns structured unit properties.
func (m *Manager) Status(ctx context.Context, unit string) (spi.UnitStatus, error) {
	var s dbusx.UnitStatus
	err := m.call(ctx, true, func(c *dbusx.Conn) (err error) { s, err = c.Status(ctx, unit); return err })
	return spi.UnitStatus(s), mapErr(err)
}

// List returns loaded units and unit files matching pattern.
func (m *Manager) List(ctx context.Context, pattern string) ([]spi.UnitListEntry, error) {
	var es []dbusx.UnitListEntry
	err := m.call(ctx, true, func(c *dbusx.Conn) (err error) { es, err = c.List(ctx, pattern); return err })
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]spi.UnitListEntry, len(es))
	for i, e := range es {
		out[i] = spi.UnitListEntry(e)
	}
	return out, nil
}

var kinds = map[string]string{dbusx.EventChanged: spi.UnitChanged, dbusx.EventJob: spi.UnitJob, dbusx.EventUnitFiles: spi.UnitFilesEvent}

// Watch subscribes to state changes of units until ctx ends.
func (m *Manager) Watch(ctx context.Context, units []string) (<-chan spi.UnitEvent, error) {
	var in <-chan dbusx.Event
	err := m.call(ctx, true, func(c *dbusx.Conn) (err error) { in, err = c.Watch(ctx, units); return err })
	if err != nil {
		return nil, mapErr(err)
	}
	out := make(chan spi.UnitEvent, cap(in))
	go func() {
		defer close(out)
		for ev := range in {
			select { // a slow consumer loses events, as on the bus side
			case out <- spi.UnitEvent{Unit: ev.Unit, ActiveState: ev.ActiveState, SubState: ev.SubState, Result: ev.Result, Kind: kinds[ev.Kind]}:
			default:
			}
		}
	}()
	return out, nil
}

// RunTransient runs argv as a transient oneshot service and waits for it.
func (m *Manager) RunTransient(ctx context.Context, name string, argv []string, env []string) (spi.JobResult, int32, error) {
	var r dbusx.JobResult
	var code int32
	err := m.call(ctx, false, func(c *dbusx.Conn) (err error) { r, code, err = c.RunTransient(ctx, name, argv, env); return err })
	return spi.JobResult(r), code, mapErr(err)
}

// StartTransient starts a long-running transient service.
func (m *Manager) StartTransient(ctx context.Context, name string, s spi.Transient) error {
	return mapErr(m.call(ctx, false, func(c *dbusx.Conn) error {
		return c.StartTransient(ctx, name, s.Argv, s.Dir, s.UID, s.GID, s.Env, s.Stdout, s.Stderr)
	}))
}

// ResetFailed clears a unit's failed state and start-rate counter.
func (m *Manager) ResetFailed(ctx context.Context, unit string) error {
	return mapErr(m.call(ctx, false, func(c *dbusx.Conn) error { return c.ResetFailed(ctx, unit) }))
}
