package proc

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// A real child process: its snapshot, its environment only while it is
// the process started at its start time, and Stop by PID and start time.
func TestSnapshotStop(t *testing.T) {
	dir := t.TempDir()
	child, err := os.StartProcess("/bin/sleep", []string{"sleep", "30"}, &os.ProcAttr{Dir: dir, Env: []string{"APP_MODE=prod"}})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("/bin/sleep unavailable: %v", err)
		}
		t.Fatal(err)
	}
	defer func() { _ = child.Kill(); _, _ = child.Wait() }()
	p := New("")
	pid := uint32(child.Pid)
	var s spi.ProcessSnapshot
	for i := 0; i < 100; i++ { // until the exec is done
		if s, err = p.Snapshot(pid); err == nil && len(s.Argv) == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil || s.Cwd != dir || !slices.Equal(s.Argv, []string{"sleep", "30"}) || !slices.Equal(s.EnvNames, []string{"APP_MODE"}) ||
		s.PPID != uint32(os.Getpid()) || s.Start == 0 || s.Exe == "" {
		t.Fatalf("snapshot %+v %v", s, err)
	}
	if env, err := p.Environ(pid, s.Start); err != nil || env["APP_MODE"] != "prod" {
		t.Fatalf("environ %v %v", env, err)
	}
	if _, err := p.Environ(pid, s.Start+1); !errors.Is(err, fault.Conflict) {
		t.Fatalf("environ of another start time: %v", err)
	}
	ctx := context.Background()
	if err := p.Stop(ctx, []spi.ProcessID{{PID: pid, Start: s.Start + 1}}, time.Second); !errors.Is(err, fault.Conflict) {
		t.Fatalf("stop of another start time: %v", err)
	}
	done := make(chan struct{})
	go func() { _, _ = child.Wait(); close(done) }()
	if err := p.Stop(ctx, []spi.ProcessID{{PID: pid, Start: s.Start}}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	<-done
}
