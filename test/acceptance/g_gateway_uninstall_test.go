//go:build harness

package acceptance

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// G-UNINSTALL: gateway uninstall is refused while a site is defined
// (AIR-CONFLICT); with none it stops the real unit over D-Bus and removes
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
	ok(t, "adm1", "gateway", "uninstall", "--yes")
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
