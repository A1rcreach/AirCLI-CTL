// Package systemdbus implements port.Units on the systemd bus primitive
// (adapter/sys/dbusx): it translates bus types into port types and bus
// failures into API error codes. It never runs a command.
package systemdbus

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/dbusx"
)

// mapErr turns a bus failure into an error of the matching kind.
func mapErr(err error) error {
	var ue *dbusx.UnitError
	if !errors.As(err, &ue) {
		return err
	}
	switch ue.Kind {
	case dbusx.NotFound:
		return fault.New(fault.NotFound, "%s", ue.Msg)
	case dbusx.Denied:
		return fault.New(fault.Denied, "%s", ue.Msg)
	}
	return fault.New(fault.Unit, "%s", ue.Msg)
}

// Manager is port.Units over a systemd bus connection.
type Manager struct{ c *dbusx.Conn }

var _ port.Units = (*Manager)(nil)

// Dial connects to the bus at addr ("" = system bus).
func Dial(addr string) (*Manager, error) {
	c, err := dbusx.Dial(addr)
	if err != nil {
		return nil, mapErr(err)
	}
	return &Manager{c}, nil
}

// Close closes the connection.
func (m *Manager) Close() error { return m.c.Close() }

func job(r dbusx.JobResult, err error) (port.JobResult, error) {
	return port.JobResult(r), mapErr(err)
}

// Reload reloads unit files.
func (m *Manager) Reload(ctx context.Context) error { return mapErr(m.c.Reload(ctx)) }

// Start starts a unit and waits for the job.
func (m *Manager) Start(ctx context.Context, unit string) (port.JobResult, error) {
	return job(m.c.Start(ctx, unit))
}

// Stop stops a unit and waits for the job.
func (m *Manager) Stop(ctx context.Context, unit string) (port.JobResult, error) {
	return job(m.c.Stop(ctx, unit))
}

// Restart restarts a unit and waits for the job.
func (m *Manager) Restart(ctx context.Context, unit string) (port.JobResult, error) {
	return job(m.c.Restart(ctx, unit))
}

// ReloadOrRestart reloads or restarts a unit and waits for the job.
func (m *Manager) ReloadOrRestart(ctx context.Context, unit string) (port.JobResult, error) {
	return job(m.c.ReloadOrRestart(ctx, unit))
}

// Enable enables a unit file and reloads.
func (m *Manager) Enable(ctx context.Context, unit string) error {
	return mapErr(m.c.Enable(ctx, unit))
}

// Disable disables a unit file and reloads.
func (m *Manager) Disable(ctx context.Context, unit string) error {
	return mapErr(m.c.Disable(ctx, unit))
}

// Status returns structured unit properties.
func (m *Manager) Status(ctx context.Context, unit string) (port.UnitStatus, error) {
	s, err := m.c.Status(ctx, unit)
	return port.UnitStatus(s), mapErr(err)
}

// List returns loaded units and unit files matching pattern.
func (m *Manager) List(ctx context.Context, pattern string) ([]port.UnitListEntry, error) {
	es, err := m.c.List(ctx, pattern)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]port.UnitListEntry, len(es))
	for i, e := range es {
		out[i] = port.UnitListEntry(e)
	}
	return out, nil
}

var kinds = map[string]string{dbusx.EventChanged: port.UnitChanged, dbusx.EventJob: port.UnitJob, dbusx.EventUnitFiles: port.UnitFilesEvent}

// Watch subscribes to state changes of units until ctx ends.
func (m *Manager) Watch(ctx context.Context, units []string) (<-chan port.UnitEvent, error) {
	in, err := m.c.Watch(ctx, units)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make(chan port.UnitEvent, cap(in))
	go func() {
		defer close(out)
		for ev := range in {
			select { // a slow consumer loses events, as on the bus side
			case out <- port.UnitEvent{Unit: ev.Unit, ActiveState: ev.ActiveState, SubState: ev.SubState, Result: ev.Result, Kind: kinds[ev.Kind]}:
			default:
			}
		}
	}()
	return out, nil
}

// RunTransient runs argv as a transient oneshot service and waits for it.
func (m *Manager) RunTransient(ctx context.Context, name string, argv []string, env []string) (port.JobResult, int32, error) {
	r, code, err := m.c.RunTransient(ctx, name, argv, env)
	return port.JobResult(r), code, mapErr(err)
}

// ResetFailed clears a unit's failed state and start-rate counter.
func (m *Manager) ResetFailed(ctx context.Context, unit string) error {
	return mapErr(m.c.ResetFailed(ctx, unit))
}
