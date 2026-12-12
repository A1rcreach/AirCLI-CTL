package world

import (
	"testing"

	csshd "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/sshd"
	dsshd "github.com/A1rcreach/AirCLI-CTL/internal/domain/sshd"
)

// The CTL service validates sshd settings with its allow list and the
// daemon checks the rendered drop-in against its own: the two agree, and
// everything the CTL service renders passes the daemon's floor.
func TestSshdAllowListsAgree(t *testing.T) {
	if len(csshd.Allowed) != len(dsshd.Allowed) || csshd.DropInName != dsshd.DropInName {
		t.Fatalf("allow lists differ: %d vs %d", len(csshd.Allowed), len(dsshd.Allowed))
	}
	all := map[string]string{}
	for k, a := range csshd.Allowed {
		d, ok := dsshd.Allowed[k]
		if !ok || d.Name != a.Name || d.Re.String() != a.Re.String() {
			t.Errorf("%s: CTL %s %s, daemon %+v", k, a.Name, a.Re, d)
		}
	}
	for k, v := range map[string]string{"passwordauthentication": "no", "maxauthtries": "3", "permitrootlogin": "no"} {
		all[k] = v
	}
	if err := dsshd.CheckDropIn(csshd.Render(all)); err != nil {
		t.Fatalf("rendered drop-in refused: %v", err)
	}
	if err := dsshd.CheckDropIn("PubkeyAuthentication no\n"); err == nil {
		t.Fatal("the floor let PubkeyAuthentication through")
	}
}
