//go:build harness

package acceptance

import (
	"context"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// restartedAfterReceipt checks a receipt-first restart: the receipt names
// the unit, then the unit runs with a new main process.
func restartedAfterReceipt(t *testing.T, units spi.UnitObserver, unit string, before uint32, out result) {
	t.Helper()
	r := decode[api.Receipt](t, out)
	if r.OpID == "" || r.Unit != unit || (r.Text.Key != "result.system.restart" && r.Text.Key != "result.system.rekey_sealed" && r.Text.Key != "result.system.rekey_promoted") {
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

// SYS-CTL: system control restart answers with the receipt, then the real
// systemd restarts the deployed control service, which comes back with its
// master key.
func TestSYS_CTLReceiptFirst(t *testing.T) {
	m := units(t)
	st, err := m.Status(context.Background(), ctlServiceUnit)
	if err != nil || st.MainPID == 0 {
		t.Fatalf("%s %+v %v", ctlServiceUnit, st, err)
	}
	deny(t, api.CodeDenied, "bob", "system", "control", "restart", "--yes")
	restartedAfterReceipt(t, m, ctlServiceUnit, st.MainPID, ok(t, "root", "system", "control", "restart", "--yes"))
	if !ctlAnswers() {
		t.Fatal("the control service did not answer after the restart")
	}
}

// SYS-BUILTIN: the built-in overview lists the control service with its
// managing command (the gateway is no unit: it is the control service's
// child); gateway status shows the running generation.
func TestSYS_BuiltinServices(t *testing.T) {
	l := decode[api.BuiltinListResult](t, ok(t, "bob", "service", "builtin", "list"))
	if len(l.Services) != 1 || l.Services[0].Unit != ctlServiceUnit || l.Services[0].ActiveState != "active" {
		t.Fatalf("builtins %+v", l.Services)
	}
	run := gatewayRunning(t)
	st := decode[api.GatewayStatusResult](t, ok(t, "bob", "gateway", "status"))
	if st.Phase != "running" || st.PID != run.PID || st.Generation != run.Generation {
		t.Fatalf("gateway status %+v", st)
	}
}
