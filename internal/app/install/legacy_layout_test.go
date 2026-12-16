package install

import (
	"bytes"
	"context"
	"path"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func TestInstallRefusesLegacySystem(t *testing.T) {
	cfg := DefaultConfig()
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	l := layout.Layout{Root: cfg.Root}
	if err := fs.EnsureDir(cfg.Root, 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := fs.EnsureDir(l.LegacySystem(), 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	acc := hostfake.NewAccounts(fs)
	in := &Installer{Units: hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir)), Directory: acc, Users: acc, Groups: acc,
		Files: fs, Snapshots: &snaps{}, Config: cfg, ConfigPath: ConfigPath, Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{}}
	_, err := in.Install(context.Background())
	if err == nil || !strings.Contains(err.Error(), ".system") {
		t.Fatalf("want refuse .system, got %v", err)
	}
}

func TestInstallRefusesLegacyLibDir(t *testing.T) {
	cfg := DefaultConfig()
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	if err := fs.EnsureDir(layout.LegacyLibDir, 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	acc := hostfake.NewAccounts(fs)
	in := &Installer{Units: hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir)), Directory: acc, Users: acc, Groups: acc,
		Files: fs, Snapshots: &snaps{}, Config: cfg, ConfigPath: ConfigPath, Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{}}
	_, err := in.Install(context.Background())
	if err == nil || !strings.Contains(err.Error(), layout.LegacyLibDir) {
		t.Fatalf("want refuse %s, got %v", layout.LegacyLibDir, err)
	}
}

func TestReinstallRefusesLegacySystem(t *testing.T) {
	cfg := DefaultConfig()
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	var out bytes.Buffer
	acc := hostfake.NewAccounts(fs)
	sn := &snaps{}
	in := &Installer{Units: hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir)), Directory: acc, Users: acc, Groups: acc,
		Files: fs, Snapshots: sn, Config: cfg, ConfigPath: ConfigPath, Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{}}
	if _, err := in.Install(context.Background()); err != nil {
		t.Fatalf("install: %v", err)
	}
	l := layout.Layout{Root: cfg.Root}
	if err := fs.EnsureDir(l.LegacySystem(), 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	in.Release = "1.2.4"
	in.Binary = []byte("ELF2")
	_, err := in.Install(context.Background())
	if err == nil || !strings.Contains(err.Error(), ".system") {
		t.Fatalf("reinstall want refuse .system, got %v", err)
	}
}

func TestUninstallRefusesLegacySystem(t *testing.T) {
	cfg := DefaultConfig()
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	var out bytes.Buffer
	acc := hostfake.NewAccounts(fs)
	in := &Installer{Units: hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir)), Directory: acc, Users: acc, Groups: acc,
		Files: fs, Snapshots: &snaps{}, Config: cfg, ConfigPath: ConfigPath, Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{}}
	if _, err := in.Install(context.Background()); err != nil {
		t.Fatalf("install: %v", err)
	}
	l := layout.Layout{Root: cfg.Root}
	if err := fs.EnsureDir(l.LegacySystem(), 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	err := in.Uninstall(context.Background())
	if err == nil || !strings.Contains(err.Error(), ".system") {
		t.Fatalf("uninstall want refuse .system, got %v", err)
	}
}
