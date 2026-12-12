package systemdbus

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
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
	if r != "failed" || fault.KindOf(err) != fault.Unit {
		t.Fatalf("failed job: %v %v", r, err)
	}
	if _, err := m.Status(ctx, "ghost.service"); !errors.Is(err, fault.NotFound) {
		t.Fatalf("status of unknown unit: %v", err)
	}
}

// ReloadUnit is a D-Bus job on a running unit; an inactive unit is a
// unit error.
func TestReloadUnit(t *testing.T) {
	f, m := setup(t)
	ctx := context.Background()
	f.Add(&fakesystemd.Unit{Name: "gw.service"})
	if _, err := m.ReloadUnit(ctx, "gw.service"); fault.KindOf(err) != fault.Unit {
		t.Fatalf("reload of an inactive unit: %v", err)
	}
	if _, err := m.Start(ctx, "gw.service"); err != nil {
		t.Fatal(err)
	}
	if r, err := m.ReloadUnit(ctx, "gw.service"); err != nil || r != "done" {
		t.Fatalf("reload: %v %v", r, err)
	}
	if _, err := m.ReloadUnit(ctx, "missing.service"); fault.KindOf(err) != fault.NotFound {
		t.Fatalf("reload of a missing unit: %v", err)
	}
	if u, _ := f.Get("gw.service"); u.Active != "active" {
		t.Fatalf("reload changed state: %+v", u)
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
	for !(seen[port.UnitJob] && seen[port.UnitFilesEvent]) {
		select {
		case ev := <-ch:
			if ev.Kind == port.UnitJob && (ev.Unit != "j.service" || ev.Result != "done") {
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
