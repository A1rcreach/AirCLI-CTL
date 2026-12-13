package nohup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

func TestLogsUnsupported(t *testing.T) {
	b := &Backend{}
	ctx := context.Background()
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
	b := &Backend{}
	tg := spi.Target{Dirs: []string{"/nonexistent-root/server/self", filepath.Dir(exe)}}
	o, err := b.Observe(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	if !o.Present || o.MainPID == 0 || !strings.HasPrefix(o.ExecStart[0], filepath.Dir(exe)) {
		t.Fatalf("%+v", o)
	}
	tg.Dirs = []string{"/nonexistent-dir"}
	if o, _ := b.Observe(context.Background(), tg); o.Present {
		t.Fatalf("found a process for nothing: %+v", o)
	}
}
