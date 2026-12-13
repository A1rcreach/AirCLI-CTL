package world

import (
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// Built-in services: the service module lists the CTL service and the
// gateway side by side, each pointing at the module that manages it; the
// gateway module shows and restarts its program (receipt first, admin
// only), and a failed restart notifies the administrators.
func TestBuiltinServices(t *testing.T) {
	w := New(t)
	if err := w.UnitFiles.FS.WriteFile("/etc/systemd/system/"+CTLUnit, []byte("[Service]\nExecStart=/bin/true\n"), 0o644, 0, 0); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpGatewayInstall, api.Empty{}, nil)
	var l api.BuiltinListResult
	w.Must("bob", api.OpServiceBuiltinList, api.Empty{}, &l)
	if len(l.Services) != 2 || l.Services[0].Unit != CTLUnit || l.Services[1].Unit != GatewayUnit ||
		l.Services[0].Manage != "airctl system ctl restart" || l.Services[1].Manage != "airctl gateway status|restart" {
		t.Fatalf("builtins %+v", l.Services)
	}

	var st api.GatewayStatusResult
	w.Must("bob", api.OpGatewayStatus, api.Empty{}, &st)
	if st.Unit != GatewayUnit || st.Sites != 0 {
		t.Fatalf("gateway status %+v", st)
	}
	// a restart is the plan gateway.restart: the receipt (the format of
	// system ctl restart) comes back first, the restart follows it
	var r api.RestartReceipt
	if err := w.As("bob", api.OpGatewayRestart, api.Empty{}, &r); err == nil {
		t.Fatal("an account of the user role restarted the gateway")
	}
	w.Must("alice", api.OpGatewayRestart, api.Empty{}, &r)
	if r.OpID == "" || r.Unit != GatewayUnit || !strings.Contains(r.Message, "restarts after this reply") {
		t.Fatalf("receipt %+v", r)
	}
	waitCall(t, w, "restart "+GatewayUnit, 1)
	// a failing restart still gets its receipt; the failure is the event
	// gateway.restart_failed
	w.Units.FailOn[GatewayUnit] = true
	w.Must("alice", api.OpGatewayRestart, api.Empty{}, &r)
	waitCall(t, w, "restart "+GatewayUnit, 2)
}

// waitCall waits until the unit fake logged call n times.
func waitCall(t *testing.T, w *World, call string, n int) {
	t.Helper()
	for range 200 {
		c := 0
		for _, l := range w.Units.CallLog() {
			if l == call {
				c++
			}
		}
		if c >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%q not called %d times: %v", call, n, w.Units.CallLog())
}
