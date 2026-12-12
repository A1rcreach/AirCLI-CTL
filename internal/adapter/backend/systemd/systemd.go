// Package systemd is the systemd service backend: it renders the
// overrides domain/unit derives from the contract as a drop-in and drives
// units through the Units (D-Bus) and UnitFiles ports it is given. Vendor
// units are never rewritten.
package systemd

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/unit"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Backend implements port.Backend over systemd.
type Backend struct {
	Units     port.UnitControl
	UnitFiles port.UnitFiles
}

var _ port.Backend = (*Backend)(nil)

func (b *Backend) Kind() service.BackendKind { return service.BackendSystemd }

func (b *Backend) Caps() port.BackendCaps {
	return port.BackendCaps{Install: true, Remove: true, Start: true, Stop: true, Restart: true, Enable: true, Logs: true, Observe: true}
}

// Render renders the overrides of domain/unit as airctl's drop-in. List
// settings start with their empty assignment (ExecStart=, Environment=,
// ...), which systemd reads as "clear what was set before".
func (b *Backend) Render(s service.Spec, o unit.Options) (port.Artifact, error) {
	fields, err := unit.Overrides(s, o)
	if err != nil {
		return port.Artifact{}, err
	}
	body := DropIn(fields)
	return port.Artifact{Name: s.Unit.Name, Body: body, Digest: service.TextDigest(body)}, nil
}

// DropIn renders fields as drop-in text, one section after the other in
// the order the fields name them.
func DropIn(fields []unit.Field) []byte {
	var b strings.Builder
	b.WriteString("# Managed by airctl. Do not edit; changes are overwritten.\n")
	section := ""
	for _, f := range fields {
		if f.Section != section {
			if section != "" {
				b.WriteByte('\n')
			}
			section = f.Section
			b.WriteString("[" + section + "]\n")
		}
		if f.Reset {
			b.WriteString(f.Key + "=\n")
		}
		for _, v := range f.Values {
			b.WriteString(f.Key + "=" + v + "\n")
		}
	}
	return []byte(b.String())
}

// fragment finds what the drop-in extends: the vendor or admin fragment
// systemd loaded (its path), or none (base: airctl writes its base unit
// unless a unit file is already in the admin directory).
func (b *Backend) fragment(ctx context.Context, name string) (frag string, base bool, err error) {
	st, err := b.Units.Status(ctx, name)
	if errors.Is(err, fault.NotFound) || (err == nil && (st.LoadState == "not-found" || st.FragmentPath == "")) {
		return "", true, nil
	}
	if err != nil {
		return "", false, err
	}
	if st.FragmentPath == path.Join(b.UnitFiles.Dir(), name) {
		return "", true, nil
	}
	return st.FragmentPath, false, nil
}

// Verify checks the drop-in on top of the fragment it will extend.
func (b *Backend) Verify(ctx context.Context, a port.Artifact) error {
	frag, _, err := b.fragment(ctx, a.Name)
	if err != nil {
		return err
	}
	return b.UnitFiles.Verify(ctx, a.Name, frag, a.Body)
}

// Install writes the drop-in (0644: it carries no secrets), the base unit
// when the unit has no fragment, reloads systemd over D-Bus and checks
// that the unit loaded.
func (b *Backend) Install(ctx context.Context, a port.Artifact) error {
	_, base, err := b.fragment(ctx, a.Name)
	if err != nil {
		return err
	}
	if err := b.UnitFiles.Write(a.Name, a.Body, base); err != nil {
		return err
	}
	if err := b.Units.DaemonReload(ctx); err != nil {
		return err
	}
	st, err := b.Units.Status(ctx, a.Name)
	if err != nil {
		return err
	}
	if st.LoadState != "loaded" {
		return fmt.Errorf("unit %s did not load (%s)", a.Name, st.LoadState)
	}
	return nil
}

// Remove deletes airctl's drop-in (and base unit) and reloads systemd.
func (b *Backend) Remove(ctx context.Context, name string) error {
	if err := b.UnitFiles.Remove(name); err != nil && !errors.Is(err, fault.NotFound) {
		return err
	}
	return b.Units.DaemonReload(ctx)
}

// Current returns airctl's drop-in for name (nil: none).
func (b *Backend) Current(ctx context.Context, name string) ([]byte, error) {
	text, _, err := b.UnitFiles.Read(name)
	if errors.Is(err, fault.NotFound) {
		return nil, nil
	}
	return text, err
}

func (b *Backend) Start(ctx context.Context, name string) (port.JobResult, error) {
	return b.Units.Start(ctx, name)
}

func (b *Backend) Stop(ctx context.Context, name string) (port.JobResult, error) {
	return b.Units.Stop(ctx, name)
}

func (b *Backend) Restart(ctx context.Context, name string) (port.JobResult, error) {
	return b.Units.Restart(ctx, name)
}

func (b *Backend) SetEnabled(ctx context.Context, name string, on bool) error {
	if on {
		return b.Units.Enable(ctx, name)
	}
	return b.Units.Disable(ctx, name)
}

// Observe reads the unit's D-Bus properties and the digest of airctl's
// drop-in; DropIns lists the other drop-ins (airctl's own is not drift).
func (b *Backend) Observe(ctx context.Context, s service.Spec) (port.Observation, error) {
	if s.Unit.Name == "" {
		return port.Observation{}, nil
	}
	st, err := b.Units.Status(ctx, s.Unit.Name)
	if err != nil && !errors.Is(err, fault.NotFound) {
		return port.Observation{}, err
	}
	o := port.Observation{
		Present:   err == nil && st.LoadState != "" && st.LoadState != "not-found",
		LoadState: st.LoadState, ActiveState: st.ActiveState, SubState: st.SubState, UnitFileState: st.UnitFileState,
		FragmentPath: st.FragmentPath, DropIns: b.foreign(s.Unit.Name, st.DropInPaths), ExecStart: st.ExecStart, User: st.User, Group: st.Group,
		WorkingDir: st.WorkingDir, MainPID: st.MainPID, NRestarts: st.NRestarts, ExecMainStatus: st.ExecMainStatus,
	}
	if text, _, err := b.UnitFiles.Read(s.Unit.Name); err == nil {
		o.ArtifactDigest = service.TextDigest(text)
	} else if !errors.Is(err, fault.NotFound) {
		return o, err
	}
	return o, nil
}

func (b *Backend) Logs(ctx context.Context, name string, lines int) ([]string, error) {
	return b.UnitFiles.Logs(ctx, name, lines)
}

// foreign drops airctl's own drop-in from the unit's drop-in paths.
func (b *Backend) foreign(name string, paths []string) []string {
	own := b.UnitFiles.DropInPath(name)
	var out []string
	for _, p := range paths {
		if p != own {
			out = append(out, p)
		}
	}
	return out
}
