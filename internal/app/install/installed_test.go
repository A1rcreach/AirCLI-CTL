package install

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func TestLoadInstalledMissingAndStrict(t *testing.T) {
	l := layout.Layout{Root: layout.DefaultRoot}
	fs := hostfake.NewFiles(l.Etc())
	in, present, err := LoadInstalled(fs, l.Installed())
	if err != nil || present || in != (Installed{}) {
		t.Fatalf("missing: %+v %v %v", in, present, err)
	}
	cfg := DefaultConfig()
	if err := SaveInstalled(fs, l.Installed(), DesiredInstalled(cfg)); err != nil {
		t.Fatal(err)
	}
	in, present, err = LoadInstalled(fs, l.Installed())
	if err != nil || !present || in != DesiredInstalled(cfg) {
		t.Fatalf("loaded: %+v %v %v", in, present, err)
	}
	if err := fs.WriteFile(l.Installed(), []byte(`{"units":{},"control":false,"gateway":false,"extra":1}`), 0o600, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadInstalled(fs, l.Installed()); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestCheckApplied(t *testing.T) {
	cfg := DefaultConfig()
	if err := CheckApplied(cfg, Installed{}, false); err != nil {
		t.Fatal(err)
	}
	if err := CheckApplied(cfg, DesiredInstalled(cfg), true); err != nil {
		t.Fatal(err)
	}
	cfg.Log.Level = "debug"
	if err := CheckApplied(cfg, DesiredInstalled(DefaultConfig()), true); err != nil {
		t.Fatalf("log.level only: %v", err)
	}
	cfg.Units.Agent = "airctl-host.service"
	cfg.Units.AgentSocket = "airctl-host.socket"
	if err := CheckApplied(cfg, DesiredInstalled(DefaultConfig()), true); err == nil {
		t.Fatal("renamed units accepted")
	}
}
