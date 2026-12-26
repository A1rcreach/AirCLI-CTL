package install

import (
	"bytes"
	"context"
	"errors"
	"path"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

type failingDisableUnits struct {
	*hostfake.Units
	failUnit string
	failErr  error
}

func (u *failingDisableUnits) Disable(ctx context.Context, unit string) error {
	if unit == u.failUnit {
		return u.failErr
	}
	return u.Units.Disable(ctx, unit)
}

func TestRollbackPropagatesDisableError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := DefaultConfig()
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	baseUnits := hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir))
	disableBoom := errors.New("dbus disable refused")
	units := &failingDisableUnits{Units: baseUnits, failUnit: DefaultAgentUnit, failErr: disableBoom}
	acc := hostfake.NewAccounts(fs)
	var out bytes.Buffer
	sn := &snaps{}
	in := &Installer{
		Config:    cfg,
		Release:   "1.2.3",
		Binary:    []byte("ELF"),
		Files:     fs,
		Units:     units,
		Snapshots: sn,
		Directory: acc,
		Users:     acc,
		Groups:    acc,
		Out:       &out,
		Clock:     &hostfake.Clock{},
	}
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("Install: %v", err)
	}
	_, err := in.Rollback(ctx, "")
	if !errors.Is(err, disableBoom) {
		t.Fatalf("expected Rollback to propagate Disable error %v, got %v", disableBoom, err)
	}
}

type failingStatusUnits struct {
	*hostfake.Units
	failUnit string
	failErr  error
}

func (u *failingStatusUnits) Status(ctx context.Context, unit string) (spi.UnitStatus, error) {
	if unit == u.failUnit {
		return spi.UnitStatus{}, u.failErr
	}
	return u.Units.Status(ctx, unit)
}

func TestRollbackPropagatesStatusError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := DefaultConfig()
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	baseUnits := hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir))
	statusBoom := errors.New("dbus status permission denied")
	units := &failingStatusUnits{Units: baseUnits, failUnit: DefaultAgentUnit, failErr: statusBoom}
	acc := hostfake.NewAccounts(fs)
	var out bytes.Buffer
	sn := &snaps{}
	in := &Installer{
		Config:    cfg,
		Release:   "1.2.3",
		Binary:    []byte("ELF"),
		Files:     fs,
		Units:     units,
		Snapshots: sn,
		Directory: acc,
		Users:     acc,
		Groups:    acc,
		Out:       &out,
		Clock:     &hostfake.Clock{},
	}
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("Install: %v", err)
	}
	_, err := in.Rollback(ctx, "")
	if !errors.Is(err, statusBoom) {
		t.Fatalf("expected Rollback to propagate Status error %v, got %v", statusBoom, err)
	}
}

var (
	_ spi.UnitControl = (*failingDisableUnits)(nil)
	_ spi.UnitControl = (*failingStatusUnits)(nil)
)
