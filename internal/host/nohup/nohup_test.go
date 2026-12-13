package nohup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func TestArtifactAndLogsUnsupported(t *testing.T) {
	b := &Backend{}
	ctx := context.Background()
	if _, err := b.Current(ctx, "x"); !errors.Is(err, fault.Unsupported) {
		t.Fatal(err)
	}
	if _, err := b.Logs(ctx, "x", 10); !errors.Is(err, fault.Unsupported) {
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
	s := machine.Service{Name: "self", Kind: "server", Backend: "nohup",
		Monitor: machine.Monitor{Paths: []string{filepath.Dir(exe)}}}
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
