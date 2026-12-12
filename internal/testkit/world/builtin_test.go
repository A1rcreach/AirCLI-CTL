package world

import (
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// Built-in services: the service module lists the CTL service and the
// gateway side by side, each pointing at the module that manages it; the
// gateway module shows and restarts its program (receipt first, admin
// only), and a failed restart notifies the administrators.
func TestBuiltinServices(t *testing.T) {
	w := New(t)
	for _, u := range []string{CTLUnit, GatewayUnit} {
		if err := w.UnitFiles.FS.WriteFile("/etc/systemd/system/"+u, []byte("[Service]\nExecStart=/bin/true\n"), 0o644, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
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
	var r api.RestartReceipt
	if err := w.As("bob", api.OpGatewayRestart, api.Empty{}, &r); err == nil {
		t.Fatal("a member restarted the gateway")
	}
	w.Must("alice", api.OpGatewayRestart, api.Empty{}, &r)
	if r.OpID == "" || r.Unit != GatewayUnit {
		t.Fatalf("receipt %+v", r)
	}
	waitFor(t, "the gateway restart", func() bool { return slices.Contains(w.Units.CallLog(), "restart "+GatewayUnit) })

	w.Units.FailOn[GatewayUnit] = true
	w.Must("alice", api.OpGatewayRestart, api.Empty{}, &r)
	waitFor(t, "the failure notification", func() bool {
		for _, n := range list(t, w, "alice") {
			if n.Topic == "gateway.restart_failed" {
				return true
			}
		}
		return false
	})
}
