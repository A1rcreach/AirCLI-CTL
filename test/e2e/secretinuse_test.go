package e2e_test

import (
	"context"
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// agentWithSecret sets agent/token, installs and starts a service that
// loads it.
func agentWithSecret(t *testing.T, w *world.World) {
	t.Helper()
	if err := secretSet(w, "alice", "agent/token", []byte("first-value")); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "alice", "agent", func(s *api.ServiceSpec) {
		s.Runtime.Systemd.Credentials = []api.ServiceCredential{{Name: "token", Ref: "secret://agent/token", Deliver: "env:AGENT_TOKEN"}}
	}); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "agent"}, nil)
}

const firstCred = "/aircreach/.airctl/secrets/services/agent/token/1.cred"

// CTL layer: when re-delivering a rotated secret fails, the binding still
// records version 1 as delivered and prune refuses to remove it; the
// re-delivery stays queued, the loop's next pass delivers the current
// version and prune then removes the old one. Every failed pass is a
// service.redelivery_failed event, the admins are notified once per
// service, secret and version, and the delivery is a service.redelivered
// event naming the version.
func TestSecretPruneKeepsVersionStillDelivered(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	agentWithSecret(t, w)
	w.Units.FailOn["agent.service"] = true
	if err := w.As("alice", api.OpSecretRotate, api.SecretSetParams{Name: "agent/token", Value: []byte("second-value")}, nil); err != nil {
		t.Fatalf("rotate with a failing re-delivery: %v", err)
	}
	for i := 0; i < 2; i++ {
		// the failed restart left the unit failed: running again, the next
		// pass restarts it and fails again
		w.Units.State["agent.service"].ActiveState, w.Units.State["agent.service"].SubState = "active", "running"
		if err := w.CTL.Redeliveries.Resume(context.Background()); err == nil {
			t.Fatal("a failing re-delivery succeeded")
		}
	}
	const failed = "SELECT count(*) FROM event_stream WHERE kind='service.redelivery_failed' AND subject='agent' AND data LIKE 'secret agent/token version 2: %'"
	if n := ctlCount(t, w, failed); n != 2 {
		t.Fatalf("failure events %d, want one per failed pass", n)
	}
	if n := ctlCount(t, w, "SELECT count(*) FROM notifications WHERE topic='service.redelivery_failed' AND subject='agent'"); n != 1 {
		t.Fatalf("failure notifications %d, want 1", n)
	}
	unit, _, _ := w.UnitFiles.Read("agent.service")
	if !strings.Contains(string(unit), "secrets/services/agent/token/1.cred") {
		t.Fatalf("failed re-delivery changed the drop-in:\n%s", unit)
	}
	if err := w.As("alice", api.OpSecretPrune, api.NameParams{Name: "agent/token"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("prune of a delivered version: %v", err)
	}
	if w.Files.M[firstCred] == nil {
		t.Fatal("delivered version removed")
	}
	var info api.SecretInfo
	w.Must("alice", api.OpSecretShow, api.NameParams{Name: "agent/token"}, &info)
	if info.Current != 2 || len(info.Versions) != 2 || info.Versions[0].State != "retiring" {
		t.Fatalf("after refused prune %+v", info)
	}
	w.Units.FailOn["agent.service"] = false
	if err := w.CTL.Redeliveries.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	unit, _, _ = w.UnitFiles.Read("agent.service")
	if !strings.Contains(string(unit), "secrets/services/agent/token/2.cred") {
		t.Fatalf("the next pass did not resume the re-delivery:\n%s", unit)
	}
	if n := ctlCount(t, w, "SELECT count(*) FROM event_stream WHERE kind='service.redelivered' AND subject='agent' AND data='secret agent/token version 2'"); n != 1 {
		t.Fatalf("delivered events %d", n)
	}
	var queued int
	if err := w.CTLDB.Read(context.Background(), func(tx ctlport.Tx) error {
		rs, err := tx.ListRedeliveries()
		queued = len(rs)
		return err
	}); err != nil || queued != 0 {
		t.Fatalf("re-delivery still queued: %d %v", queued, err)
	}
	w.Must("alice", api.OpSecretPrune, api.NameParams{Name: "agent/token"}, nil)
	if w.Files.M[firstCred] != nil {
		t.Fatal("pruned version file kept")
	}
}

// Daemon floor: a secret.version.remove step on a file a unit drop-in
// still loads is refused with a conflict and the file stays, whatever
// the control service believes about delivered versions.
func TestSecretRemoveRefusedWhileReferenced(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	agentWithSecret(t, w)
	payload, _ := json.Marshal(api.SecretRemove{Version: 1})
	p := api.Plan{RequestID: "req-ctl:rm-1", Key: "ctl:rm-1", Subject: "agent/token",
		Steps: []api.Step{{Intent: api.IntentSecretRemove, Target: "agent/token", Payload: payload}}}
	err := w.Daemon(api.OpPlanApply, p, nil)
	if world.Code(err) != api.CodeConflict || !strings.Contains(err.Error(), "err.detail.plan.version_secret_still_referred_drop") {
		t.Fatalf("remove of a referenced version: %v", err)
	}
	if w.Files.M[firstCred] == nil {
		t.Fatal("referenced version file removed")
	}
	// not referenced any more: the same step removes it
	w.Must("alice", api.OpServiceUninstall, api.ServiceUninstallParams{Name: "agent"}, nil)
	p.RequestID, p.Key = "req-ctl:rm-2", "ctl:rm-2"
	if err := w.Daemon(api.OpPlanApply, p, nil); err != nil {
		t.Fatal(err)
	}
	if w.Files.M[firstCred] != nil {
		t.Fatal("unreferenced version file kept")
	}
}

// A sealed version is an owned cred-file: the ledger keeps the sha256 of
// its ciphertext (never the content) and forgets it once removed.
func TestSecretVersionOwnedDigest(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := secretSet(w, "alice", "x", []byte("owned-value")); err != nil {
		t.Fatal(err)
	}
	f := "/aircreach/.airctl/secrets/services/x/1.cred"
	cipher, _, err := w.Files.ReadFile(f, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	it, ok := ownedOf(t, w, f)
	if !ok || it.Kind != string(machine.KindCredFile) || it.Digest != sha256hex.Sum(cipher) {
		t.Fatalf("owned %+v %v", it, ok)
	}
	w.Must("alice", api.OpSecretDelete, api.NameParams{Name: "x"}, nil)
	if _, ok := ownedOf(t, w, f); ok {
		t.Fatal("removed version still owned")
	}
}
