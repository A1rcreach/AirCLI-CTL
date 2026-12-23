package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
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
	t.Parallel()
	w := world.New(t)
	withCertSite(t, w)
	before := placedFiles(t, w)
	old := w.Gateway.Admin()
	if err := w.Gateway.Handover(); err != nil {
		t.Fatal(err)
	}
	cur := w.Gateway.Admin()
	if cur == old || !servesWeb(t, w) {
		t.Fatalf("the new generation does not serve the applied site:\n%s", caddyConfig(t, w))
	}
	if after := placedFiles(t, w); !slices.Equal(before, after) {
		t.Fatalf("placed targets changed: %v -> %v", before, after)
	}
	if _, err := fakecaddy.Running(old.Socket); err == nil {
		t.Fatal("the old generation still runs")
	}
	if n := ctlEventCount(t, w, api.EventGatewayUpgraded); n != 1 {
		t.Fatalf("%d gateway.upgraded events", n)
	}
	// the administrators' inbox tells of it (info), nobody else's
	if ns := topicNotices(t, w, "alice", api.EventGatewayUpgraded); len(ns) != 1 || ns[0].Severity != "info" || ns[0].Subject != "gateway" {
		t.Fatalf("gateway.upgraded notifications %+v", ns)
	}
	if ns := topicNotices(t, w, "bob", api.EventGatewayUpgraded); len(ns) != 0 {
		t.Fatalf("a non-admin was told: %+v", ns)
	}
	loads := cur.Loads()
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	if cur.Loads() <= loads {
		t.Fatal("an apply after the handover did not reach the new generation")
	}
}

// Nothing applied: the new generation runs its startup configuration.
func TestHandoverWithNothingApplied(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := w.Gateway.Handover(); err != nil {
		t.Fatal(err)
	}
	if n := w.Gateway.Admin().Loads(); n != 0 {
		t.Fatalf("%d loads into the new generation", n)
	}
	if n := ctlEventCount(t, w, api.EventGatewayUpgraded); n != 1 {
		t.Fatalf("%d gateway.upgraded events", n)
	}
}

// A new generation that cannot take what last passed (the sealed key
// gone) is stopped: the old one keeps serving, nothing in ctl.db moves,
// gateway.upgrade_failed with a notification.
func TestHandoverFailureKeepsOld(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	withCertSite(t, w)
	before := placedFiles(t, w)
	old := w.Gateway.Admin()
	if err := w.Files.Remove(w.Layout.Certs() + "/web/key.cred"); err != nil {
		t.Fatal(err)
	}
	if err := w.Gateway.Handover(); err == nil {
		t.Fatal("the handover passed without the key")
	}
	if w.Gateway.Admin() != old || !servesWeb(t, w) {
		t.Fatal("the old generation stopped serving")
	}
	if after := placedFiles(t, w); !slices.Equal(before, after) {
		t.Fatalf("placed files changed: %v -> %v", before, after)
	}
	if n := ctlEventCount(t, w, api.EventGatewayUpgradeFailed); n != 1 {
		t.Fatalf("%d gateway.upgrade_failed events", n)
	}
	if n := ctlEventCount(t, w, api.EventGatewayUpgraded); n != 0 {
		t.Fatalf("%d gateway.upgraded events", n)
	}
	if ns := topicNotices(t, w, "alice", api.EventGatewayUpgradeFailed); len(ns) != 1 || ns[0].Severity != "error" {
		t.Fatalf("gateway.upgrade_failed notifications %+v", ns)
	}
	if ns := topicNotices(t, w, "alice", api.EventGatewayUpgraded); len(ns) != 0 {
		t.Fatalf("an upgrade notification after a failure: %+v", ns)
	}
}

// topicNotices are the notifications of a topic an account sees.
func topicNotices(t *testing.T, w *world.World, as, topic string) []api.NotificationInfo {
	t.Helper()
	var r api.NotifyListResult
	w.Must(as, api.OpNotifyList, api.NotifyListParams{}, &r)
	var out []api.NotificationInfo
	for _, n := range r.Notifications {
		if n.Topic == topic {
			out = append(out, n)
		}
	}
	return out
}
