// Package systemd is the systemd service backend: it renders the contract
// with domain/unit and drives units through the Units (D-Bus) and
// UnitFiles ports it is given.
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
	FS        port.Files // reads vendor unit fragments
}

var _ port.Backend = (*Backend)(nil)

func (b *Backend) Kind() service.BackendKind { return service.BackendSystemd }

func (b *Backend) Caps() port.BackendCaps {
	return port.BackendCaps{Install: true, Remove: true, Start: true, Stop: true, Restart: true, Reload: true, Enable: true, Logs: true, Observe: true}
}

func (b *Backend) Render(s service.Spec, o unit.Options) (port.Artifact, error) {
	body, err := unit.Render(s, o)
	if err != nil {
		return port.Artifact{}, err
	}
	return port.Artifact{Name: s.Unit.Name, Body: body, Digest: service.TextDigest(body)}, nil
}

func (b *Backend) Verify(ctx context.Context, a port.Artifact) error {
	return b.UnitFiles.Verify(ctx, a.Name, a.Body)
}

// Install writes the unit (0644: units carry no secrets), reloads systemd
// and checks that it loaded.
func (b *Backend) Install(ctx context.Context, a port.Artifact) error {
	if err := b.UnitFiles.Write(a.Name, a.Body, 0o644); err != nil {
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

func (b *Backend) Remove(ctx context.Context, name string) error {
	if err := b.UnitFiles.Remove(name); err != nil && !errors.Is(err, fault.NotFound) {
		return err
	}
	return b.Units.DaemonReload(ctx)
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

// Reload reloads the unit over D-Bus (ReloadUnit).
func (b *Backend) Reload(ctx context.Context, name string) (port.JobResult, error) {
	return b.Units.ReloadUnit(ctx, name)
}

func (b *Backend) SetEnabled(ctx context.Context, name string, on bool) error {
	if on {
		return b.Units.Enable(ctx, name)
	}
	return b.Units.Disable(ctx, name)
}

// Observe reads the unit's D-Bus properties and the digest of airctl's
// unit file.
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
		FragmentPath: st.FragmentPath, DropIns: st.DropInPaths, ExecStart: st.ExecStart, User: st.User, Group: st.Group,
		WorkingDir: st.WorkingDir, MainPID: st.MainPID, NRestarts: st.NRestarts, ExecMainStatus: st.ExecMainStatus,
	}
	if text, _, err := b.UnitFiles.Read(s.Unit.Name); err == nil {
		o.ArtifactDigest = service.TextDigest(text)
	} else if !errors.Is(err, fault.NotFound) {
		return o, err
	}
	return o, nil
}

// ReadArtifact reads the fragment systemd loaded for name: airctl's unit
// directory or a vendor directory (/lib/systemd/system, /usr/lib/...).
func (b *Backend) ReadArtifact(ctx context.Context, name string) (port.Original, error) {
	if text, _, err := b.UnitFiles.Read(name); err == nil {
		return port.Original{Name: name, Body: text, Path: path.Join(b.UnitFiles.Dir(), name)}, nil
	} else if !errors.Is(err, fault.NotFound) {
		return port.Original{}, err
	}
	st, err := b.Units.Status(ctx, name)
	if err != nil {
		return port.Original{}, err
	}
	frag := st.FragmentPath
	if st.LoadState == "not-found" || frag == "" {
		return port.Original{}, fmt.Errorf("unit %s: %w", name, fault.NotFound)
	}
	if !vendorDir(frag) || path.Base(frag) != name {
		return port.Original{}, fmt.Errorf("unit %s is loaded from %s, which airctl does not take over", name, frag)
	}
	text, _, err := b.FS.ReadFile(frag, 1<<20)
	if err != nil {
		return port.Original{}, err
	}
	return port.Original{Name: name, Body: text, Path: frag, Vendor: true}, nil
}

// Restore removes airctl's unit when the original is a vendor unit (systemd
// then loads it again), otherwise reinstalls the original text.
func (b *Backend) Restore(ctx context.Context, o port.Original) error {
	if vendorDir(o.Path) {
		return b.Remove(ctx, o.Name)
	}
	return b.Install(ctx, port.Artifact{Name: o.Name, Body: o.Body, Digest: service.TextDigest(o.Body)})
}

func vendorDir(p string) bool {
	for _, d := range []string{"/lib/systemd/system/", "/usr/lib/systemd/system/"} {
		if strings.HasPrefix(p, d) && !strings.Contains(strings.TrimPrefix(p, d), "/") {
			return true
		}
	}
	return false
}

func (b *Backend) Logs(ctx context.Context, name string, lines int) ([]string, error) {
	return b.UnitFiles.Logs(ctx, name, lines)
}
