package e2e_test

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/sshdconf"
)

// Everything the control service renders passes the host agent's floor, and the
// floor refuses what is never allow-listed.
func TestRenderedSshdDropInPassesFloor(t *testing.T) {
	t.Parallel()
	all := map[string]string{}
	for k, a := range sshdconf.Allowed {
		d, ok := sshdconf.Allowed[k]
		if !ok || d.Name != a.Name || d.Re.String() != a.Re.String() {
			t.Errorf("%s: CTL %s %s, daemon %+v", k, a.Name, a.Re, d)
		}
	}
	for k, v := range map[string]string{"passwordauthentication": "no", "maxauthtries": "3", "permitrootlogin": "no"} {
		all[k] = v
	}
	if err := sshdconf.CheckDropIn(sshdconf.Render(all)); err != nil {
		t.Fatalf("rendered drop-in refused: %v", err)
	}
	if err := sshdconf.CheckDropIn("PubkeyAuthentication no\n"); err == nil {
		t.Fatal("the floor let PubkeyAuthentication through")
	}
}
