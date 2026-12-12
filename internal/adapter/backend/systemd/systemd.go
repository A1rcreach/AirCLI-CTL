// Package systemd is the systemd service backend: it reports a
// registered service's unit through the Units (D-Bus) and UnitFiles
// ports it is given. The plan executors change units; this backend only
// observes them.
package systemd

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Backend implements port.Backend over systemd.
type Backend struct {
	Units     port.UnitControl
	UnitFiles port.UnitFiles
}

var _ port.Backend = (*Backend)(nil)

func (b *Backend) Kind() string { return "systemd" }

// Current returns airctl's drop-in of unit (nil: none).
func (b *Backend) Current(_ context.Context, unit string) ([]byte, error) {
	text, _, err := b.UnitFiles.Read(unit)
	if errors.Is(err, fault.NotFound) {
		return nil, nil
	}
	return text, err
}

// Observe reads the unit's D-Bus properties and the digest of airctl's
// drop-in; DropIns lists the other drop-ins (airctl's own is not drift).
func (b *Backend) Observe(ctx context.Context, s machine.Service) (port.Observation, error) {
	if s.Unit == "" {
		return port.Observation{}, nil
	}
	st, err := b.Units.Status(ctx, s.Unit)
	if err != nil && !errors.Is(err, fault.NotFound) {
		return port.Observation{}, err
	}
	o := port.Observation{
		Present:   err == nil && st.LoadState != "" && st.LoadState != "not-found",
		LoadState: st.LoadState, ActiveState: st.ActiveState, SubState: st.SubState, UnitFileState: st.UnitFileState,
		FragmentPath: st.FragmentPath, DropIns: b.foreign(s.Unit, st.DropInPaths), ExecStart: st.ExecStart, User: st.User, Group: st.Group,
		WorkingDir: st.WorkingDir, MainPID: st.MainPID, NRestarts: st.NRestarts, ExecMainStatus: st.ExecMainStatus,
	}
	if text, _, err := b.UnitFiles.Read(s.Unit); err == nil {
		o.ArtifactDigest = machine.Digest(text)
	} else if !errors.Is(err, fault.NotFound) {
		return o, err
	}
	return o, nil
}

func (b *Backend) Logs(ctx context.Context, unit string, lines int) ([]string, error) {
	return b.UnitFiles.Logs(ctx, unit, lines)
}

// foreign drops airctl's own drop-in from the unit's drop-in paths.
func (b *Backend) foreign(unit string, paths []string) []string {
	own := b.UnitFiles.DropInPath(unit)
	var out []string
	for _, p := range paths {
		if p != own {
			out = append(out, p)
		}
	}
	return out
}
