package systemd

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakesystemd"
)

func setup(t *testing.T) (*fakesystemd.Fake, *Manager) {
	f := fakesystemd.Start(t)
	m, err := Dial(f.Addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return f, m
}

func TestJobLifecycleAndStatus(t *testing.T) {
	f, m := setup(t)
	ctx := context.Background()
	f.Add(&fakesystemd.Unit{Name: "demo.service", User: "ops", Group: "ops"})
	if err := m.Enable(ctx, "demo.service"); err != nil {
		t.Fatal(err)
	}
	// JobRemoved arrives before the reply (fake ordering) → early-result path.
	for i := 0; i < 20; i++ {
		if r, err := m.Start(ctx, "demo.service"); err != nil || r != "done" {
			t.Fatalf("start %v %v", r, err)
		}
	}
	st, err := m.Status(ctx, "demo.service")
	if err != nil || st.ActiveState != "active" || st.UnitFileState != "enabled" || st.User != "ops" || len(st.ExecStart) != 1 {
		t.Fatalf("status %+v %v", st, err)
	}
	if _, err := m.Stop(ctx, "demo.service"); err != nil {
		t.Fatal(err)
	}
	if err := m.Disable(ctx, "demo.service"); err != nil {
		t.Fatal(err)
	}
	if u, _ := f.Get("demo.service"); u.Active != "inactive" || u.FileState != "disabled" {
		t.Fatalf("fake state %+v", u)
	}
	if f.Reloads != 2 {
		t.Fatalf("reloads %d", f.Reloads)
	}
}

func TestErrorsMapToCodes(t *testing.T) {
	f, m := setup(t)
	ctx := context.Background()
	_, err := m.Start(ctx, "missing.service")
	if fault.KindOf(err) != fault.NotFound {
		t.Fatalf("missing: %v", err)
	}
	f.Add(&fakesystemd.Unit{Name: "bad.service", FailStart: true})
	r, err := m.Start(ctx, "bad.service")
	if r != "failed" || fault.KindOf(err) != fault.ServiceFailed {
		t.Fatalf("failed job: %v %v", r, err)
	}
	if _, err := m.Status(ctx, "ghost.service"); !errors.Is(err, fault.NotFound) {
		t.Fatalf("status of unknown unit: %v", err)
	}
}

func TestListClassifiesLoadedAndFiles(t *testing.T) {
	f, m := setup(t)
	f.Add(&fakesystemd.Unit{Name: "a.service", Active: "active", Sub: "running", FileState: "enabled"})
	f.Add(&fakesystemd.Unit{Name: "b.service"})
	f.Add(&fakesystemd.Unit{Name: "c.socket"})
	es, err := m.List(context.Background(), "*.service")
	if err != nil || len(es) != 2 {
		t.Fatalf("%+v %v", es, err)
	}
}

func TestWatchDeliversPropertiesChanged(t *testing.T) {
	f, m := setup(t)
	f.Add(&fakesystemd.Unit{Name: "w.service"})
	f.Add(&fakesystemd.Unit{Name: "other.service"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := m.Watch(ctx, []string{"w.service"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = m.Start(ctx, "other.service") // not watched: no event
	_, _ = m.Start(ctx, "w.service")
	select {
	case ev := <-ch:
		if ev.Unit != "w.service" || ev.ActiveState != "active" {
			t.Fatalf("event %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no event")
	}
	cancel()
	for range ch {
	}
}

func TestWatchDeliversJobsAndUnitFiles(t *testing.T) {
	f, m := setup(t)
	f.Add(&fakesystemd.Unit{Name: "j.service", DropIns: []string{"/etc/systemd/system/j.service.d/a.conf"}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := m.Watch(ctx, []string{"j.service"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(ctx, "j.service"); err != nil {
		t.Fatal(err)
	}
	if err := m.Enable(ctx, "j.service"); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	deadline := time.After(3 * time.Second)
	for !(seen[spi.UnitJob] && seen[spi.UnitFilesEvent]) {
		select {
		case ev := <-ch:
			if ev.Kind == spi.UnitJob && (ev.Unit != "j.service" || ev.Result != "done") {
				t.Fatalf("job event %+v", ev)
			}
			seen[ev.Kind] = true
		case <-deadline:
			t.Fatalf("events seen: %v", seen)
		}
	}
	st, err := m.Status(ctx, "j.service")
	if err != nil || len(st.DropInPaths) != 1 {
		t.Fatalf("drop-ins %+v %v", st.DropInPaths, err)
	}
}

func TestTransientUnit(t *testing.T) {
	f, m := setup(t)
	ctx := context.Background()
	r, code, err := m.RunTransient(ctx, "airctl-apt-1.service", []string{"/usr/bin/apt-get", "install", "-y", "hello"}, []string{"DEBIAN_FRONTEND=noninteractive"})
	if err != nil || r != "done" || code != 0 {
		t.Fatalf("%v %v %v", r, code, err)
	}
	r, code, err = m.RunTransient(ctx, "airctl-apt-2.service", []string{"/usr/bin/apt-get", "install", "-y", "fail"}, nil)
	if err == nil || r != "failed" || code != 100 {
		t.Fatalf("failure: %v %v %v", r, code, err)
	}
	log := f.CallLog()
	if log[len(log)-1] != "ResetFailedUnit airctl-apt-2.service" {
		t.Fatalf("log %v", log)
	}
	// a long-running one keeps running after its start job
	s := spi.Transient{Argv: []string{"/srv/app", "-v"}, Dir: "/srv", UID: 1000, GID: 1000, Env: []string{"A=1"}, Stdout: "/srv/out.log"}
	if err := m.StartTransient(ctx, "airctl-respawn-app-7.service", s); err != nil {
		t.Fatal(err)
	}
	if st, err := m.Status(ctx, "airctl-respawn-app-7.service"); err != nil || st.ActiveState != "active" {
		t.Fatalf("respawned: %+v %v", st, err)
	}
}

// A dropped bus connection is replaced on the next call.
func TestReconnectsAfterDrop(t *testing.T) {
	f, m := setup(t)
	ctx := context.Background()
	f.Add(&fakesystemd.Unit{Name: "demo.service", User: "ops", Group: "ops"})
	old := m.c
	_ = old.Close() // what the bus does when dbus-daemon restarts
	if _, err := m.Status(ctx, "demo.service"); err != nil {
		t.Fatalf("status after drop: %v", err)
	}
	if m.c == old || !m.c.Connected() {
		t.Fatal("not reconnected")
	}
	_ = m.c.Close()
	if r, err := m.Start(ctx, "demo.service"); err != nil || r != "done" {
		t.Fatalf("start after drop: %v %v", r, err)
	}
}

// Reload, CanReload, LoadError and the service counters travel over
// D-Bus: a unit without a reload command refuses the job, a stopped
// service keeps no counters (math.MaxUint64).
func TestReloadAndCounters(t *testing.T) {
	f, m := setup(t)
	ctx := context.Background()
	f.Add(&fakesystemd.Unit{Name: "r.service", CanReload: true})
	f.Add(&fakesystemd.Unit{Name: "plain.service", LoadError: "bad ExecStart="})
	st, err := m.Status(ctx, "r.service")
	if err != nil || !st.CanReload || st.LoadError != "" || st.CPUUsageNSec != math.MaxUint64 || st.MemoryMax != math.MaxUint64 {
		t.Fatalf("stopped r: %+v %v", st, err)
	}
	if _, err := m.Start(ctx, "r.service"); err != nil {
		t.Fatal(err)
	}
	if r, err := m.Reload(ctx, "r.service"); err != nil || r != "done" {
		t.Fatalf("reload %v %v", r, err)
	}
	st, _ = m.Status(ctx, "r.service")
	if st.CPUUsageNSec != 2_000_000_000 || st.MemoryCurrent != 16<<20 || st.TasksCurrent != 2 || st.IOReadBytes != 8192 || st.IOWriteBytes != 1024 {
		t.Fatalf("running r: %+v", st)
	}
	if _, err := m.Reload(ctx, "plain.service"); err == nil {
		t.Fatal("reload of a unit without ExecReload= succeeded")
	}
	if st, _ := m.Status(ctx, "plain.service"); st.CanReload || st.LoadError != "bad ExecStart=" {
		t.Fatalf("plain: %+v", st)
	}
}
