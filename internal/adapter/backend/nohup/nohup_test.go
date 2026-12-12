package nohup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func TestWritesUnsupported(t *testing.T) {
	b := &Backend{}
	ctx := context.Background()
	if c := b.Caps(); !c.Observe || c.Install || c.Start || c.Stop {
		t.Fatalf("caps %+v", c)
	}
	if _, err := b.Start(ctx, "x"); !errors.Is(err, fault.Unsupported) {
		t.Fatal(err)
	}
	if _, err := b.Stop(ctx, "x"); !errors.Is(err, fault.Unsupported) {
		t.Fatal(err)
	}
	if _, err := b.Reload(ctx, "x"); !errors.Is(err, fault.Unsupported) || b.Caps().Reload {
		t.Fatal(err)
	}
	if err := b.Install(ctx, port.Artifact{}); !errors.Is(err, fault.Unsupported) {
		t.Fatal(err)
	}
}

// Observe finds the test process itself by its executable directory.
func TestObserveFindsProcess(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, _ = filepath.EvalSymlinks(exe)
	b := &Backend{Root: "/nonexistent-root"}
	s := service.Spec{Name: "self", Kind: "server", Backend: service.BackendNohup,
		Monitor: service.MonitorScope{Paths: []string{filepath.Dir(exe)}}}
	o, err := b.Observe(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if !o.Present || o.MainPID == 0 || !strings.HasPrefix(o.ExecStart[0], filepath.Dir(exe)) {
		t.Fatalf("%+v", o)
	}
	s.Monitor.Paths = []string{"/nonexistent-dir"}
	if o, _ := b.Observe(context.Background(), s); o.Present {
		t.Fatalf("found a process for nothing: %+v", o)
	}
}
