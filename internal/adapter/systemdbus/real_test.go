//go:build harness

package systemdbus

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// TestRealSystemd runs inside test/harness (real systemd 257 as PID 1 of a
// private namespace) over the real system bus.
func TestRealSystemd(t *testing.T) {
	ctx := context.Background()
	m, err := Dial("")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	unit := "airctl-it.service"
	path := "/etc/systemd/system/" + unit
	text := "[Unit]\nDescription=airctl integration\n[Service]\nExecStart=/bin/sleep 600\n[Install]\nWantedBy=multi-user.target\n"
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	if err := m.DaemonReload(ctx); err != nil {
		t.Fatal(err)
	}
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	events, err := m.Watch(wctx, []string{unit})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Enable(ctx, unit); err != nil {
		t.Fatal(err)
	}
	if r, err := m.Start(ctx, unit); err != nil || r != "done" {
		t.Fatalf("start: %v %v", r, err)
	}
	st, err := m.Status(ctx, unit)
	if err != nil || st.ActiveState != "active" || st.SubState != "running" || st.UnitFileState != "enabled" || st.MainPID == 0 {
		t.Fatalf("status %+v %v", st, err)
	}
	if len(st.ExecStart) != 2 || st.ExecStart[0] != "/bin/sleep" {
		t.Fatalf("exec start %v", st.ExecStart)
	}
	waitState(t, events, "active")
	if _, err := m.Restart(ctx, unit); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Stop(ctx, unit); err != nil {
		t.Fatal(err)
	}
	waitState(t, events, "inactive")
	if err := m.Disable(ctx, unit); err != nil {
		t.Fatal(err)
	}
	st, _ = m.Status(ctx, unit)
	if st.UnitFileState != "disabled" || st.ActiveState != "inactive" {
		t.Fatalf("after stop/disable %+v", st)
	}
	list, err := m.List(ctx, "airctl-*.service")
	if err != nil || len(list) != 1 || list[0].Name != unit {
		t.Fatalf("list %+v %v", list, err)
	}
	// Failing start is reported with its job result.
	bad := "airctl-bad.service"
	_ = os.WriteFile("/etc/systemd/system/"+bad, []byte("[Service]\nType=oneshot\nExecStart=/bin/false\n"), 0o644)
	defer os.Remove("/etc/systemd/system/" + bad)
	_ = m.DaemonReload(ctx)
	if r, err := m.Start(ctx, bad); err == nil || r != "failed" {
		t.Fatalf("bad start: %v %v", r, err)
	}
	// Transient oneshot units.
	if r, code, err := m.RunTransient(ctx, "airctl-tr-ok.service", []string{"/bin/true"}, nil); err != nil || r != "done" || code != 0 {
		t.Fatalf("transient ok: %v %v %v", r, code, err)
	}
	if r, code, err := m.RunTransient(ctx, "airctl-tr-bad.service", []string{"/usr/bin/false"}, nil); err == nil || code != 1 {
		t.Fatalf("transient bad: %v %v %v", r, code, err)
	}
}

func waitState(t *testing.T, ch <-chan port.UnitEvent, s string) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case ev := <-ch:
			if ev.ActiveState == s {
				return
			}
		case <-deadline:
			t.Fatalf("no %s event", s)
		}
	}
}
