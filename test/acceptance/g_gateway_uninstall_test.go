//go:build harness

package acceptance

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// G-UNINSTALL: gateway uninstall is refused while a site is defined
// (AIR-CONFLICT); with none the receipt comes back first, then the daemon
// stops the real unit over D-Bus (event gateway.uninstalled) and removes
// the stored sites, the drop-in, the base unit and the startup file, so
// systemd no longer loads the unit. Install and apply bring it back.
func TestG_GatewayUninstall(t *testing.T) {
	ok(t, "adm1", "gateway", "site", "set", "un", "--host", "un.example.org", "--route", "/=console", "--yes")
	deny(t, api.CodeConflict, "adm1", "gateway", "uninstall", "--yes")
	if !exists(gwBase) {
		t.Fatal("the refused uninstall removed the base unit")
	}
	ok(t, "adm1", "gateway", "site", "delete", "un", "--yes")
	deny(t, api.CodeDenied, "alice", "gateway", "uninstall", "--yes")
	r := decode[api.Receipt](t, ok(t, "adm1", "gateway", "uninstall", "--yes"))
	if r.OpID == "" || r.Unit != gwUnit || !strings.Contains(r.Message, "after this reply") {
		t.Fatalf("receipt %+v", r)
	}
	uninstalled := func() bool {
		for _, e := range decode[[]api.Event](t, ok(t, "adm1", "events", "-n", "1000")) {
			if e.Kind == api.EventGatewayUninstallFailed && e.Data == r.OpID {
				t.Fatalf("uninstall failed: %+v", e)
			}
			if e.Kind == api.EventGatewayUninstalled && e.Data == r.OpID {
				return true
			}
		}
		return false
	}
	for i := 0; !uninstalled(); i++ {
		if i == 100 {
			t.Fatal("no event gateway.uninstalled")
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, f := range []string{gwSites, gwConfig, gwBase, gwDropIn} {
		if exists(f) {
			t.Errorf("%s left after the uninstall", f)
		}
	}
	// systemd no longer knows the unit (Status reports it not found)
	if st, _ := units(t).Status(context.Background(), gwUnit); st.ActiveState == "active" || st.LoadState != "not-found" {
		t.Errorf("%s after the uninstall: %+v", gwUnit, st)
	}
	ok(t, "adm1", "gateway", "install", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
	if st, _ := units(t).Status(context.Background(), gwUnit); st.ActiveState != "active" {
		t.Fatalf("%s after install and apply: %+v", gwUnit, st)
	}
}
