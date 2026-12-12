//go:build harness

package acceptance

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/systemdbus"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// gwUnit stands in for the gateway program's unit (gateway.unit): a
// sleeping placeholder unit so the real systemd restarts something. The
// CTL service's unit (web.ctl_unit) is the deployed one.
const gwUnit = "gateway-caddy.service"

// placeholder starts a sleeping unit and returns its main PID.
func placeholder(t *testing.T, unit string) (*systemdbus.Manager, uint32) {
	t.Helper()
	if err := os.WriteFile("/etc/systemd/system/"+unit, []byte("[Service]\nExecStart=/bin/sleep infinity\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	units, err := systemdbus.Dial("")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := units.DaemonReload(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := units.Start(ctx, unit); err != nil {
		t.Fatal(err)
	}
	st, err := units.Status(ctx, unit)
	if err != nil || st.MainPID == 0 {
		t.Fatalf("%s did not start: %+v %v", unit, st, err)
	}
	return units, st.MainPID
}

// restartedAfterReceipt checks a receipt-first restart: the receipt names
// the unit, then the unit runs with a new main process.
func restartedAfterReceipt(t *testing.T, units port.UnitObserver, unit string, before uint32, out result) {
	t.Helper()
	r := decode[api.RestartReceipt](t, out)
	if r.OpID == "" || r.Unit != unit || !strings.Contains(r.Message, "after this reply") {
		t.Fatalf("receipt %+v", r)
	}
	for i := 0; i < 100; i++ {
		st, _ := units.Status(context.Background(), unit)
		if st.ActiveState == "active" && st.MainPID != 0 && st.MainPID != before {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s was not restarted (main pid still %d)", unit, before)
}

// SYS-CTL: system ctl restart answers with the receipt, then the real
// systemd restarts the deployed CTL service, which comes back with its
// master key.
func TestSYS_CTLRestartReceiptFirst(t *testing.T) {
	m := units(t)
	st, err := m.Status(context.Background(), ctlServiceUnit)
	if err != nil || st.MainPID == 0 {
		t.Fatalf("%s %+v %v", ctlServiceUnit, st, err)
	}
	deny(t, api.CodeDenied, "bob", "system", "ctl", "restart", "--yes")
	restartedAfterReceipt(t, m, ctlServiceUnit, st.MainPID, ok(t, "root", "system", "ctl", "restart", "--yes"))
	if !ctlAnswers() {
		t.Fatal("the CTL service did not answer after the restart")
	}
}

// SYS-BUILTIN: the built-in overview lists the CTL service and the
// gateway with their managing commands; gateway status shows the real
// unit and gateway restart restarts it through a unit.restart plan,
// answering once the unit runs with a new main process.
func TestSYS_BuiltinServices(t *testing.T) {
	units, before := placeholder(t, gwUnit)
	l := decode[api.BuiltinListResult](t, ok(t, "bob", "service", "builtin", "list"))
	if len(l.Services) != 2 || l.Services[0].Unit != ctlServiceUnit || l.Services[1].Unit != gwUnit || l.Services[1].ActiveState != "active" {
		t.Fatalf("builtins %+v", l.Services)
	}
	st := decode[api.GatewayStatusResult](t, ok(t, "bob", "gateway", "status"))
	if st.Unit != gwUnit || st.ActiveState != "active" || st.MainPID != before {
		t.Fatalf("gateway status %+v", st)
	}
	deny(t, api.CodeDenied, "bob", "gateway", "restart", "--yes")
	if r := decode[api.OpResult](t, ok(t, "root", "gateway", "restart", "--yes")); r.OpID == "" {
		t.Fatalf("restart %+v", r)
	}
	if st, err := units.Status(context.Background(), gwUnit); err != nil || st.ActiveState != "active" || st.MainPID == 0 || st.MainPID == before {
		t.Fatalf("%s after restart: %+v %v (main pid before %d)", gwUnit, st, err, before)
	}
}
