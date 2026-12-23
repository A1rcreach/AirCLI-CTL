package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// Built-in services: the service module lists the control service, pointing
// at the module that manages it (the gateway is the control service's child,
// not a unit); the gateway module shows its process.
func TestBuiltinServices(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := w.UnitFiles.FS.WriteFile("/etc/systemd/system/"+world.ControlUnit, []byte("[Service]\nExecStart=/bin/true\n"), 0o644, 0, 0); err != nil {
		t.Fatal(err)
	}
	var l api.BuiltinListResult
	w.Must("bob", api.OpServiceBuiltinList, api.Empty{}, &l)
	if len(l.Services) != 1 || l.Services[0].Unit != world.ControlUnit || l.Services[0].Manage != "airctl system control restart" {
		t.Fatalf("builtins %+v", l.Services)
	}
	var st api.GatewayStatusResult
	w.Must("bob", api.OpGatewayStatus, api.Empty{}, &st)
	if st.Phase != "running" || st.Generation != 1 || st.PID == 0 || st.Sites != 0 || st.Sandbox == "" {
		t.Fatalf("gateway status %+v", st)
	}
}
