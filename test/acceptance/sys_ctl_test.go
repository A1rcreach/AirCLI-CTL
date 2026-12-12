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
)

// ctlUnit stands in for the CTL service's unit (web.ctl_unit).
const ctlUnit = "ctlacc.service"

// SYS-CTL: system ctl restart answers with the receipt, then the real
// systemd restarts the unit (a new main process).
func TestSYS_CTLRestartReceiptFirst(t *testing.T) {
	if err := os.WriteFile("/etc/systemd/system/"+ctlUnit, []byte("[Service]\nExecStart=/bin/sleep infinity\n"), 0o644); err != nil {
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
	if _, err := units.Start(ctx, ctlUnit); err != nil {
		t.Fatal(err)
	}
	before, _ := units.Status(ctx, ctlUnit)
	deny(t, api.CodeDenied, "bob", "system", "ctl", "restart", "--yes")
	r := decode[api.CTLRestartResult](t, ok(t, "root", "system", "ctl", "restart", "--yes"))
	if r.OpID == "" || r.Unit != ctlUnit || !strings.Contains(r.Message, "after this reply") {
		t.Fatalf("receipt %+v", r)
	}
	for i := 0; i < 100; i++ {
		st, _ := units.Status(ctx, ctlUnit)
		if st.ActiveState == "active" && st.MainPID != 0 && st.MainPID != before.MainPID {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s was not restarted (main pid still %d)", ctlUnit, before.MainPID)
}
