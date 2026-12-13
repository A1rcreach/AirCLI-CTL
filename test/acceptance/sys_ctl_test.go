//go:build harness

package acceptance

import (
	"context"
	"strings"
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
func TestSYS_CTLReceiptFirst(t *testing.T) {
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
// unit (installed by setup, run by the base unit) and gateway restart is
// receipt-first: the receipt comes back, then the real systemd restarts
// the gateway with a new main process, which gets the applied sites back
// without an apply.
func TestSYS_BuiltinServices(t *testing.T) {
	units := units(t)
	_ = units.ResetFailed(context.Background(), gwUnit) // repeated runs (-test.count) hit StartLimitBurst
	if st, _ := units.Status(context.Background(), gwUnit); st.ActiveState != "active" {
		ok(t, "adm1", "gateway", "apply", "--yes")
	}
	cur, err := units.Status(context.Background(), gwUnit)
	if err != nil || cur.MainPID == 0 {
		t.Fatalf("%s %+v %v", gwUnit, cur, err)
	}
	before := cur.MainPID
	l := decode[api.BuiltinListResult](t, ok(t, "bob", "service", "builtin", "list"))
	if len(l.Services) != 2 || l.Services[0].Unit != ctlServiceUnit || l.Services[1].Unit != gwUnit || l.Services[1].ActiveState != "active" {
		t.Fatalf("builtins %+v", l.Services)
	}
	st := decode[api.GatewayStatusResult](t, ok(t, "bob", "gateway", "status"))
	if st.Unit != gwUnit || st.ActiveState != "active" || st.MainPID != before {
		t.Fatalf("gateway status %+v", st)
	}
	deny(t, api.CodeDenied, "bob", "gateway", "restart", "--yes")
	want := caddyConf(t)
	restartedAfterReceipt(t, units, gwUnit, before, ok(t, "root", "gateway", "restart", "--yes"))
	// the new process starts from the startup file; the CTL service's
	// placement loop hears the unit active with a new main PID (the
	// daemon's unit.state_changed event) and, after its debounce, places and loads
	// what last passed again
	for i := 0; caddyConfOK() != want; i++ {
		if i == 100 {
			t.Fatal("the restarted gateway does not run the applied sites")
		}
		time.Sleep(100 * time.Millisecond)
	}
}
