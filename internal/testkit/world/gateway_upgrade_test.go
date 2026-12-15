package world

import (
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

// A handover (the gateway program's file replaced) loads what last
// passed into the new generation under the same placed targets before it
// becomes current; the old one ends; applies afterwards reach the new
// one; gateway.upgraded.
func TestHandoverCarriesApplied(t *testing.T) {
	w := New(t)
	withCertSite(t, w)
	before := placedFiles(t, w)
	old := w.Gateway.Admin()
	if err := w.Gateway.Handover(); err != nil {
		t.Fatal(err)
	}
	cur := w.Gateway.Admin()
	if cur == old || !w.servesWeb(t) {
		t.Fatalf("the new generation does not serve the applied site:\n%s", w.caddyConfig(t))
	}
	if after := placedFiles(t, w); !slices.Equal(before, after) {
		t.Fatalf("placed targets changed: %v -> %v", before, after)
	}
	if _, err := fakecaddy.Running(old.Socket); err == nil {
		t.Fatal("the old generation still runs")
	}
	if n := w.ctlEvents(t, api.EventGatewayUpgraded); n != 1 {
		t.Fatalf("%d gateway.upgraded events", n)
	}
	loads := cur.Loads()
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	if cur.Loads() <= loads {
		t.Fatal("an apply after the handover did not reach the new generation")
	}
}

// Nothing applied: the new generation runs its startup configuration.
func TestHandoverWithNothingApplied(t *testing.T) {
	w := New(t)
	if err := w.Gateway.Handover(); err != nil {
		t.Fatal(err)
	}
	if n := w.Gateway.Admin().Loads(); n != 0 {
		t.Fatalf("%d loads into the new generation", n)
	}
	if n := w.ctlEvents(t, api.EventGatewayUpgraded); n != 1 {
		t.Fatalf("%d gateway.upgraded events", n)
	}
}

// A new generation that cannot take what last passed (the sealed key
// gone) is stopped: the old one keeps serving, nothing in ctl.db moves,
// gateway.upgrade_failed with a notification.
func TestHandoverFailureKeepsOld(t *testing.T) {
	w := New(t)
	withCertSite(t, w)
	before := placedFiles(t, w)
	old := w.Gateway.Admin()
	if err := w.Files.Remove(w.Layout.Certs() + "/web/key.cred"); err != nil {
		t.Fatal(err)
	}
	if err := w.Gateway.Handover(); err == nil {
		t.Fatal("the handover passed without the key")
	}
	if w.Gateway.Admin() != old || !w.servesWeb(t) {
		t.Fatal("the old generation stopped serving")
	}
	if after := placedFiles(t, w); !slices.Equal(before, after) {
		t.Fatalf("placed files changed: %v -> %v", before, after)
	}
	if n := w.ctlEvents(t, api.EventGatewayUpgradeFailed); n != 1 {
		t.Fatalf("%d gateway.upgrade_failed events", n)
	}
	if n := w.ctlEvents(t, api.EventGatewayUpgraded); n != 0 {
		t.Fatalf("%d gateway.upgraded events", n)
	}
}
