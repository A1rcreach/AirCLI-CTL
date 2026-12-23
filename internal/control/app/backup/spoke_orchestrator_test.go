package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sync"
	"testing"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

type fakeRelay struct {
	mu          sync.Mutex
	online      map[string]bool
	relayBlobs  map[string][]byte
	pushedBlobs map[string][]byte
	pullCalls   int
	pushCalls   int
}

func (r *fakeRelay) IsNodeOnline(nodeID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.online[nodeID]
}

func (r *fakeRelay) PullBackupBlob(_ context.Context, _, _, relayToken, _ string, dst io.Writer) (int64, string, error) {
	r.mu.Lock()
	r.pullCalls++
	data := append([]byte(nil), r.relayBlobs[relayToken]...)
	r.mu.Unlock()
	h := sha256.Sum256(data)
	n, err := io.Copy(dst, bytes.NewReader(data))
	return n, hex.EncodeToString(h[:]), err
}

func (r *fakeRelay) PushRestoreBlob(_ context.Context, _, _, token, _ string, _ int64, src io.Reader) (int64, string, error) {
	data, err := io.ReadAll(src)
	if err != nil {
		return 0, "", err
	}
	h := sha256.Sum256(data)
	r.mu.Lock()
	r.pushCalls++
	if r.pushedBlobs == nil {
		r.pushedBlobs = map[string][]byte{}
	}
	r.pushedBlobs[token] = data
	r.mu.Unlock()
	return int64(len(data)), hex.EncodeToString(h[:]), nil
}

func newSpokeMod(t *testing.T) (*Module, *fakeRepo, *memBlobStore, *fakeRelay) {
	t.Helper()
	clk := &fakeClock{now: time.Unix(1798000000, 0).UTC()}
	repo := newFakeRepo()
	bs := newMemBlobStore()
	relay := &fakeRelay{
		online:     map[string]bool{"spoke-1": true},
		relayBlobs: map[string][]byte{},
	}
	mod := &Module{
		Store:  repo,
		Sealer: fakeSealer{},
		Clock:  clk,
		IDs:    ids.Random{Clock: clock.System{}},
		Blobs:  fakeBlobFactory{store: bs},
		Codec:  fakeCodec{},
		Relay:  relay,
	}
	return mod, repo, bs, relay
}

func TestSpokeHubRelayZeroCredentialsAndRestore(t *testing.T) {
	t.Parallel()
	mod, repo, bs, relay := newSpokeMod(t)
	ctx := context.Background()
	spokeID := "spoke-1"

	targetKey := bytes.Repeat([]byte{0x11}, 32)
	tg := dbackup.Target{
		ID:                "tg-relay",
		Name:              "relay-target",
		Kind:              dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"bkt","prefix":"p","addressing":"path"}`,
		SecretSealed:      append([]byte("sealed:"), []byte(`{"access_key":"AKIA","secret_key":"SECRET"}`)...),
		TargetKeySealed:   append([]byte("sealed:"), targetKey...),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	pol := dbackup.Policy{
		ID:                    "pol-relay",
		Name:                  "relay-host-paths",
		SourceKind:            dbackup.SourceHostPaths,
		NodeID:                &spokeID,
		SourceSpecJSON:        `{"paths":["/etc/app"]}`,
		TargetID:              tg.ID,
		ScheduleExpr:          "@daily",
		Timezone:              "UTC",
		MisfirePolicy:         dbackup.MisfireSkip,
		RetentionJSON:         `{"keep_last":5,"min_keep":1}`,
		FailureAlertThreshold: 1,
		Enabled:               true,
	}
	repo.targets[tg.ID] = tg
	repo.policies[pol.ID] = pol

	run, err := mod.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, pol.SourceSpecJSON)
	if err != nil {
		t.Fatalf("startSpokePolicyRunAsync: %v", err)
	}

	items, err := mod.PendingBackupWork(ctx, spokeID)
	if err != nil || len(items) != 1 || items[0].Kind != string(dn.WorkBackupRun) || items[0].JobID != run.ID {
		t.Fatalf("unexpected pending work: items=%+v err=%v", items, err)
	}

	// Grant for hub_relay MUST provide TargetKey for ACBK encryption and MUST NOT expose external credentials/config.
	grant, err := mod.HandleBackupGrant(ctx, spokeID, run.ID, string(dn.WorkBackupRun))
	if err != nil {
		t.Fatalf("HandleBackupGrant: %v", err)
	}
	if grant.TransferMode != string(dbackup.TransferHubRelay) {
		t.Fatalf("expected hub_relay, got %q", grant.TransferMode)
	}
	if !bytes.Equal(grant.TargetKey, targetKey) {
		t.Fatalf("target key mismatch")
	}
	if len(grant.TargetSecret) != 0 || grant.TargetConfigJSON != "" || grant.TargetKind != "" {
		t.Fatalf("SECURITY VIOLATION: hub_relay grant leaked external target credentials/config: kind=%q cfg=%q secretLen=%d",
			grant.TargetKind, grant.TargetConfigJSON, len(grant.TargetSecret))
	}

	// Simulate Spoke staging encrypted .acbk and reporting relay_ready.
	blob := []byte("ACBK-encrypted-payload-bytes")
	sum := sha256.Sum256(blob)
	cipherSHA := hex.EncodeToString(sum[:])
	relay.relayBlobs["tok-1"] = blob

	if err := mod.HandleBackupReport(ctx, spokeID, port.BackupNodeReport{
		RunID:            run.ID,
		Phase:            "relay_ready",
		RelayToken:       "tok-1",
		HeaderSHA256:     "hdr-sha",
		PayloadSHA256:    "pay-sha",
		CiphertextSHA256: cipherSHA,
		CiphertextBytes:  int64(len(blob)),
	}); err != nil {
		t.Fatalf("HandleBackupReport(relay_ready): %v", err)
	}
	if relay.pullCalls != 1 {
		t.Fatalf("expected 1 PullBackupBlob call, got %d", relay.pullCalls)
	}

	snaps, _ := repo.ListBackupSnapshots(pol.ID, false)
	if len(snaps) != 1 || snaps[0].ID != grant.SnapshotID {
		t.Fatalf("expected 1 committed snapshot, got %+v", snaps)
	}
	if _, ok := bs.objs[snaps[0].ObjectKey]; !ok {
		t.Fatalf("expected .acbk object %q written to target store", snaps[0].ObjectKey)
	}
	if _, ok := bs.objs[snaps[0].ManifestKey]; !ok {
		t.Fatalf("expected .manifest.json %q written to target store", snaps[0].ManifestKey)
	}

	// Restore via hub_relay: Hub pushes ciphertext over StreamBlob, Spoke gets zero external credentials.
	doneCh, err := mod.StartSpokeRestore(ctx, snaps[0].ID, "", nil, nil)
	if err != nil {
		t.Fatalf("StartSpokeRestore: %v", err)
	}
	if relay.pushCalls != 1 {
		t.Fatalf("expected 1 PushRestoreBlob call, got %d", relay.pushCalls)
	}
	rItems, err := mod.PendingBackupWork(ctx, spokeID)
	if err != nil || len(rItems) != 1 || rItems[0].Kind != string(dn.WorkBackupRestore) {
		t.Fatalf("expected 1 WorkBackupRestore pending, got %+v err=%v", rItems, err)
	}
	rGrant, err := mod.HandleBackupGrant(ctx, spokeID, rItems[0].JobID, string(dn.WorkBackupRestore))
	if err != nil {
		t.Fatalf("HandleBackupGrant(restore): %v", err)
	}
	if len(rGrant.TargetSecret) != 0 || rGrant.TargetConfigJSON != "" {
		t.Fatalf("SECURITY VIOLATION: hub_relay restore grant leaked external target credentials")
	}
	if err := mod.HandleBackupReport(ctx, spokeID, port.BackupNodeReport{
		RunID: rItems[0].JobID,
		Phase: "succeeded",
	}); err != nil {
		t.Fatalf("HandleBackupReport(restore succeeded): %v", err)
	}
	if err := <-doneCh; err != nil {
		t.Fatalf("restore doneCh: %v", err)
	}
}

func TestSpokeDirectModeAndCancel(t *testing.T) {
	t.Parallel()
	mod, repo, _, _ := newSpokeMod(t)
	ctx := context.Background()
	spokeID := "spoke-1"

	targetKey := bytes.Repeat([]byte{0x22}, 32)
	targetSecret := []byte(`{"access_key":"AKIA","secret_key":"SEC"}`)
	tg := dbackup.Target{
		ID:                "tg-direct",
		Name:              "direct-target",
		Kind:              dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"bkt","prefix":"d","addressing":"path"}`,
		SecretSealed:      append([]byte("sealed:"), targetSecret...),
		TargetKeySealed:   append([]byte("sealed:"), targetKey...),
		TransferMode:      dbackup.TransferDirect,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	pol := dbackup.Policy{
		ID:                    "pol-direct",
		Name:                  "direct-docker",
		SourceKind:            dbackup.SourceServiceDocker,
		NodeID:                &spokeID,
		SourceSpecJSON:        `{"service_name":"web"}`,
		TargetID:              tg.ID,
		ScheduleExpr:          "@daily",
		Timezone:              "UTC",
		MisfirePolicy:         dbackup.MisfireSkip,
		RetentionJSON:         `{"keep_last":5,"min_keep":1}`,
		FailureAlertThreshold: 1,
		Enabled:               true,
	}
	repo.targets[tg.ID] = tg
	repo.policies[pol.ID] = pol

	// 1. Direct run succeeds.
	run, err := mod.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, pol.SourceSpecJSON)
	if err != nil {
		t.Fatalf("startSpokePolicyRunAsync: %v", err)
	}
	grant, err := mod.HandleBackupGrant(ctx, spokeID, run.ID, string(dn.WorkBackupRun))
	if err != nil {
		t.Fatalf("HandleBackupGrant: %v", err)
	}
	if grant.TransferMode != string(dbackup.TransferDirect) || !bytes.Equal(grant.TargetSecret, targetSecret) || grant.TargetConfigJSON == "" {
		t.Fatalf("expected direct grant to include scoped target credentials/config")
	}
	// Renew lease while running.
	if err := mod.HandleBackupReport(ctx, spokeID, port.BackupNodeReport{RunID: run.ID, Phase: "running"}); err != nil {
		t.Fatalf("HandleBackupReport(running): %v", err)
	}
	// Complete direct upload.
	if err := mod.HandleBackupReport(ctx, spokeID, port.BackupNodeReport{
		RunID:            run.ID,
		Phase:            "succeeded",
		ManifestSHA256:   "man-sha",
		CiphertextSHA256: "cip-sha",
		CiphertextBytes:  1024,
	}); err != nil {
		t.Fatalf("HandleBackupReport(succeeded): %v", err)
	}
	snaps, _ := repo.ListBackupSnapshots(pol.ID, false)
	if len(snaps) != 1 || snaps[0].CiphertextBytes != 1024 {
		t.Fatalf("expected 1 direct snapshot, got %+v", snaps)
	}

	// 2. Direct run cancelled releases lease and marks run cancelled.
	run2, err := mod.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, pol.SourceSpecJSON)
	if err != nil {
		t.Fatalf("startSpokePolicyRunAsync(2): %v", err)
	}
	mod.cancelSpokeWorkEntry(run2.ID)
	got2, ok, _ := repo.GetBackupRun(run2.ID)
	if !ok || got2.State != dbackup.RunCancelled {
		t.Fatalf("expected run2 cancelled, got ok=%v state=%q", ok, got2.State)
	}
	if _, leased := repo.leases[pol.ID]; leased {
		t.Fatalf("expected lease to be released after cancel")
	}

	// 3. Direct target isolation invariant: refuses sharing with hub_control.
	if err := dbackup.ValidateTargetSharing(dbackup.TransferDirect, dbackup.SourceServiceDocker, []dbackup.SourceKind{dbackup.SourceHubControl}); err == nil {
		t.Fatalf("expected direct target sharing with hub_control to be rejected")
	}
}
