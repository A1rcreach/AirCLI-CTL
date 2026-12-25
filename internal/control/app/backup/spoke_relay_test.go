package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dnode "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wait"
)

func TestRunLocalServiceBackupRedactsErrorDetail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	repo := backupkit.NewSQLiteStore(t)
	tg := relayTarget("tg-s3")
	tg.TargetKeySealed = sealTargetKey("tg-s3", []byte("tkey"))
	pol := dbackup.Policy{
		ID: "pol-local", Name: "local-svc", SourceKind: dbackup.SourceServiceDocker,
		TargetID: tg.ID, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	m := &Module{
		Store:      repo,
		Clock:      clk,
		IDs:        ids.Random{Clock: clk},
		Sealer:     &hostfake.Sealer{},
		Blobs:      fakeBlobFactory{store: newMemBlobStore()},
		Codec:      fakeCodec{},
		HostStream: failingHostStreamer{err: errors.New("token=secret-xyz-123\nsecond-line")},
	}
	_, err := localServiceBackupDriver{m: m}.Execute(ctx, resolvedServiceBackup{policy: pol, target: tg, installationID: "inst-test", spec: dbackup.SourceSpec{ServiceName: "nginx"}})
	if err == nil {
		t.Fatal("expected runLocalServiceBackup to fail")
	}
	runs := repo.ListRuns(t, pol.ID)
	if len(runs) != 1 {
		t.Fatalf("expected 1 run row, got %d", len(runs))
	}
	for _, r := range runs {
		if r.State != dbackup.RunFailed {
			t.Fatalf("run.State = %s, want failed", r.State)
		}
		if strings.Contains(r.ErrorDetail, "secret-xyz-123") || strings.Contains(r.ErrorDetail, "\n") {
			t.Fatalf("run.ErrorDetail leaked secret or newline: %q", r.ErrorDetail)
		}
	}
}

// P1-1: a failed success-commit on a hub_relay Spoke run must converge the run
// to failed, release the lease and roll back the objects this run uploaded.
func TestFinalizeSpokeCommitFailureConvergesRunAndRollsBackRelayObjects(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	repo := backupkit.NewSQLiteStore(t)
	failStore := &failInsertSnapStore{SQLiteStore: repo}
	node := "spoke-1"
	tg := relayTarget("tg-relay")
	pol := dbackup.Policy{
		ID: "pol-relay", Name: "relay-pol", SourceKind: dbackup.SourceHostPaths, NodeID: &node, TargetID: tg.ID,
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, FailureAlertThreshold: 1, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)
	run := seedSpokeRun(t, repo, pol, "run-1", "tok-1", clk.Now(), dbackup.RunRunning)

	bs := newMemBlobStore()
	bs.objs["p/old.acbk"] = []byte("old")
	bs.objs["p/inst-test/pol-relay/new.acbk"] = []byte("cipher")
	bs.objs["p/inst-test/pol-relay/new.manifest.json"] = []byte("manifest")
	// An older snapshot already recorded in DB must never be touched.
	repo.MustInsertSnapshot(t, dbackup.Snapshot{ID: "s-old", PolicyID: pol.ID, TargetID: tg.ID, ObjectKey: "p/old.acbk", ManifestKey: "p/old.manifest.json"})

	m := &Module{
		Store: failStore, Clock: clk, IDs: ids.Random{Clock: clk}, Sealer: &hostfake.Sealer{}, Blobs: fakeBlobFactory{store: bs}, Codec: fakeCodec{},
		spokes: spokeRegistry{work: map[string]spokeWork{}},
	}
	entry := &workEntry[backupWork]{
		id: run.ID, nodeID: node, doneCh: make(chan error, 1),
		payload: backupWork{
			snapshotID: "s-new", objectKey: "p/inst-test/pol-relay/new.acbk",
			manifestKey: "p/inst-test/pol-relay/new.manifest.json", policy: pol, target: tg, run: run,
			installationID: "inst-test",
		},
	}
	m.spokes.putWork(entry.id, entry)

	err := m.finalizeSpokeBackupSuccess(ctx, entry, "sha-new", "cipher-new", 128)
	if err == nil {
		t.Fatal("expected commit failure to be returned")
	}
	got := repo.MustGetRun(t, run.ID)
	if got.State != dbackup.RunFailed || got.ErrorCode != "commit_failed" {
		t.Fatalf("run = %+v, want failed/commit_failed", got)
	}
	if repo.HasLease(t, pol.ID) {
		t.Fatal("expected policy lease released after commit failure")
	}
	if _, ok := bs.objs[entry.payload.objectKey]; ok {
		t.Fatal("expected uploaded .acbk rolled back")
	}
	if _, ok := bs.objs[entry.payload.manifestKey]; ok {
		t.Fatal("expected uploaded manifest rolled back")
	}
	if _, ok := bs.objs["p/old.acbk"]; !ok {
		t.Fatal("recorded older object must not be deleted")
	}
	if snaps := repo.ListSnapshots(t, pol.ID, true); len(snaps) != 1 || snaps[0].ID == "s-new" {
		t.Fatal("snapshot must not be recorded after failed commit")
	}
	if p := repo.MustGetPolicy(t, pol.ID); p.ConsecutiveFailures != 1 {
		t.Fatalf("consecutive failures = %d, want 1", p.ConsecutiveFailures)
	}
	select {
	case ferr := <-entry.doneCh:
		if ferr == nil {
			t.Fatal("waiter must observe the commit failure")
		}
	default:
		t.Fatal("waiter was not finished")
	}
}

// P1-1: losing the lease (Conflict) must not overwrite the run or release a
// lease now owned by someone else, but hub_relay orphans are still rolled back.
func TestFinalizeSpokeCommitLeaseLostDoesNotClobberNewOwner(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	repo := backupkit.NewSQLiteStore(t)
	node := "spoke-1"
	tg := relayTarget("tg-relay")
	pol := dbackup.Policy{ID: "pol-relay", Name: "relay-pol", SourceKind: dbackup.SourceHostPaths, NodeID: &node, TargetID: tg.ID, Enabled: true}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)
	// Seed run-1 and policy lease under tok-other while entry holds stale tok-old.
	run := seedSpokeRun(t, repo, pol, "run-1", "tok-other", clk.Now(), dbackup.RunRunning)
	run.LeaseToken = "tok-old"

	bs := newMemBlobStore()
	bs.objs["k-new.acbk"] = []byte("cipher")
	bs.objs["k-new.manifest.json"] = []byte("manifest")
	m := &Module{
		Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, Sealer: &hostfake.Sealer{}, Blobs: fakeBlobFactory{store: bs}, Codec: fakeCodec{},
		spokes: spokeRegistry{work: map[string]spokeWork{}},
	}
	entry := &workEntry[backupWork]{
		id: run.ID, nodeID: node,
		payload: backupWork{
			snapshotID: "s-new", objectKey: "k-new.acbk", manifestKey: "k-new.manifest.json",
			policy: pol, target: tg, run: run, installationID: "inst-test",
		},
	}
	err := m.finalizeSpokeBackupSuccess(ctx, entry, "sha-new", "cipher-new", 128)
	if err == nil {
		t.Fatal("expected lease-lost conflict")
	}
	if got := repo.MustGetRun(t, run.ID); got.State != dbackup.RunRunning || got.ErrorCode != "" {
		t.Fatalf("run re-owned by another lease must not be overwritten, got %+v", got)
	}
	if !repo.HasLease(t, pol.ID) {
		t.Fatal("other owner's lease must stay intact")
	}
	if len(bs.objs) != 0 {
		t.Fatalf("unrecorded hub_relay uploads should be rolled back, remaining=%v", bs.objs)
	}
}

// direct-mode uploads are written by the Spoke; the Hub must not delete them on
// commit failure (it may not even be able to reach the Spoke-local path).
func TestFinalizeSpokeCommitFailureDirectModeKeepsSpokeObjects(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	repo := backupkit.NewSQLiteStore(t)
	failStore := &failInsertSnapStore{SQLiteStore: repo}
	node := "spoke-1"
	tg := relayTarget("tg-direct")
	tg.TransferMode = dbackup.TransferDirect
	pol := dbackup.Policy{ID: "pol-direct", Name: "direct-pol", SourceKind: dbackup.SourceHostPaths, NodeID: &node, TargetID: tg.ID, Enabled: true}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)
	run := seedSpokeRun(t, repo, pol, "run-1", "tok-1", clk.Now(), dbackup.RunRunning)
	bs := newMemBlobStore()
	bs.objs["k.acbk"] = []byte("cipher")
	m := &Module{Store: failStore, Clock: clk, IDs: ids.Random{Clock: clk}, Sealer: &hostfake.Sealer{}, Blobs: fakeBlobFactory{store: bs}, Codec: fakeCodec{}, spokes: spokeRegistry{work: map[string]spokeWork{}}}
	entry := &workEntry[backupWork]{id: run.ID, nodeID: node, payload: backupWork{snapshotID: "s-new", objectKey: "k.acbk", manifestKey: "k.manifest.json", policy: pol, target: tg, run: run}}
	_ = m.finalizeSpokeBackupSuccess(ctx, entry, "sha", "cipher", 6)
	if _, ok := bs.objs["k.acbk"]; !ok {
		t.Fatal("direct-mode object written by the Spoke must not be deleted by the Hub")
	}
	if got := repo.MustGetRun(t, run.ID); got.State != dbackup.RunFailed {
		t.Fatalf("run state = %s, want failed", got.State)
	}
	if repo.HasLease(t, pol.ID) {
		t.Fatal("lease must be released")
	}
}

// P1-2: retention after a Spoke success must not open a filesystem+direct target on the Hub.
func TestFinalizeSpokeSuccessSkipsRetentionOnSpokeLocalTarget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	repo := backupkit.NewSQLiteStore(t)
	tg, pol, _, obj := spokeLocalFixture(t, repo, clk)
	run := seedSpokeRun(t, repo, pol, "run-1", "tok-1", clk.Now(), dbackup.RunRunning)
	fac := &fsDirFactory{}
	aud := &recordingAuditor{}
	m := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, Blobs: fac, Codec: newRealCodec(), Audit: aud, spokes: spokeRegistry{work: map[string]spokeWork{}}}
	entry := &workEntry[backupWork]{
		id: run.ID, nodeID: "spoke-1",
		payload: backupWork{
			snapshotID: "s-new", objectKey: "inst-test/pol-local/snapshots/new.acbk",
			manifestKey: "inst-test/pol-local/manifests/new.manifest.json", policy: pol, target: tg, run: run,
			installationID: "inst-test",
		},
	}
	m.spokes.putWork(entry.id, entry)
	if err := m.finalizeSpokeBackupSuccess(ctx, entry, "sha-new", "cipher-new", 64); err != nil {
		t.Fatalf("finalizeSpokeBackupSuccess: %v", err)
	}
	if n := fac.openCount(tg.ID); n != 0 {
		t.Fatalf("retention opened Spoke-local target on Hub %d times, want 0", n)
	}
	assertFilesExist(t, obj)
	if repo.MustGetSnapshot(t, "s-old").DeletedAt != nil {
		t.Fatal("Hub must not prune Spoke-local snapshots")
	}
	for _, r := range aud.snapshot() {
		if strings.Contains(r.Detail, "retention_open_failed") || r.Outcome == "retention_open_failed" {
			t.Fatalf("unexpected retention_open_failed audit: %+v", r)
		}
	}
	if got := repo.MustGetRun(t, run.ID); got.State != dbackup.RunSucceeded {
		t.Fatalf("run state = %s, want succeeded", got.State)
	}
	if repo.HasLease(t, pol.ID) {
		t.Fatal("lease must be released after success")
	}
}

// P2-2: decrypted service plaintext must land in the Hub temp dir that GC sweeps.
func TestLocalServiceRestorePlaintextLandsInHubTempDir(t *testing.T) {
	t.Parallel()
	mod, repo, bs, _ := newSpokeMod(t)
	hubDir := t.TempDir()
	mod.Hub = fakeHub{tmpDir: hubDir}
	host := &tempObservingHostStream{}
	mod.HostStream = host
	ctx := context.Background()
	targetKey := bytes.Repeat([]byte{0x11}, 32)
	tg := dbackup.Target{
		ID: "tg-local", Name: "local", Kind: dbackup.TargetFilesystem,
		ConfigJSON: `{"path":"/tmp/x","prefix":"p"}`, TargetKeySealed: sealTargetKey("tg-local", targetKey),
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPrivateAllowed,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`, Enabled: true,
	}
	pol := dbackup.Policy{
		ID: "pol-local", Name: "local-pol", SourceKind: dbackup.SourceServiceDocker,
		SourceSpecJSON: `{"service_name":"web"}`, TargetID: tg.ID, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)
	repo.MustInsertSnapshot(t, dbackup.Snapshot{ID: "snap-l", PolicyID: pol.ID, TargetID: tg.ID, RunID: "run-l", ObjectKey: "p/x.acbk", CiphertextBytes: 8, CreatedAt: 1})
	bs.objs["p/x.acbk"] = []byte("cipher-bytes")

	sysBefore := countPrefix(t, os.TempDir(), "acbk-plain-")
	var seenInHub int
	host.observe = func() { seenInHub = countPrefix(t, hubDir, "acbk-plain-") }
	if _, err := mod.RunServiceRestore(ctx, port.ServiceRestoreRequest{ServiceName: "web", SnapshotID: "snap-l"}); err != nil {
		t.Fatalf("RunServiceRestore: %v", err)
	}
	if host.calls != 1 {
		t.Fatalf("StreamRestore calls = %d, want 1", host.calls)
	}
	if seenInHub != 1 {
		t.Fatalf("acbk-plain-* files in Hub temp dir during restore = %d, want 1", seenInHub)
	}
	if got := countPrefix(t, os.TempDir(), "acbk-plain-"); got != sysBefore {
		t.Fatalf("plaintext leaked into system temp dir: before=%d after=%d", sysBefore, got)
	}
	if got := countPrefix(t, hubDir, "acbk-plain-"); got != 0 {
		t.Fatalf("plaintext temp file not removed after restore, left=%d", got)
	}

	// Restart self-heal: a stale acbk-plain-* residual is removed by gcLocalTempDir,
	// a fresh one (possibly in-flight restore) is kept.
	now := mod.Clock.Now()
	stale := filepath.Join(hubDir, "acbk-plain-stale.tar")
	fresh := filepath.Join(hubDir, "acbk-plain-fresh.tar")
	_ = os.WriteFile(stale, []byte("x"), 0o600)
	_ = os.WriteFile(fresh, []byte("x"), 0o600)
	old := now.Add(-3 * time.Hour)
	_ = os.Chtimes(stale, old, old)
	_ = os.Chtimes(fresh, now, now)
	mod.gcLocalTempDir(ctx, hubDir, now)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale acbk-plain-* residual must be swept by gcLocalTempDir")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("fresh acbk-plain-* file must be preserved")
	}
}

// P2-3: cancelling one of two concurrent restores of the same snapshot must
// only remove that restore's spokeWork entry.
func TestRunServiceRestoreCancelIsolatedPerRestore(t *testing.T) {
	t.Parallel()
	mod, repo, bs, _ := newSpokeMod(t)
	spokeID := "spoke-1"
	tg := relayTarget("tg-r")
	node := spokeID
	pol := dbackup.Policy{ID: "pol-r", Name: "svc-pol", SourceKind: dbackup.SourceServiceDocker, SourceSpecJSON: `{"service_name":"web"}`, TargetID: tg.ID, NodeID: &node, Enabled: true}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)
	repo.MustInsertSnapshot(t, dbackup.Snapshot{ID: "snap-remote", PolicyID: pol.ID, TargetID: tg.ID, RunID: "run-x", ObjectKey: "p/snap.acbk", CiphertextBytes: 3, CreatedAt: 1})
	bs.objs["p/snap.acbk"] = []byte("cipher")

	restoreIDs := func() map[string]bool {
		mod.spokes.mu.Lock()
		defer mod.spokes.mu.Unlock()
		out := map[string]bool{}
		for id, e := range mod.spokes.work {
			if e.workKind() == dnode.WorkBackupRestore {
				out[id] = true
			}
		}
		return out
	}
	waitNew := func(known map[string]bool) string {
		var found string
		wait.Eventually(t, "restore work queued", func() bool {
			for id := range restoreIDs() {
				if !known[id] {
					found = id
					return true
				}
			}
			return false
		})
		return found
	}

	ctxA, cancelA := context.WithCancel(context.Background())
	errA := make(chan error, 1)
	go func() {
		_, err := mod.RunServiceRestore(ctxA, port.ServiceRestoreRequest{ServiceName: "web", SnapshotID: "snap-remote"})
		errA <- err
	}()
	idA := waitNew(map[string]bool{})

	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()
	errB := make(chan error, 1)
	go func() {
		_, err := mod.RunServiceRestore(ctxB, port.ServiceRestoreRequest{ServiceName: "web", SnapshotID: "snap-remote"})
		errB <- err
	}()
	idB := waitNew(map[string]bool{idA: true})

	cancelA()
	select {
	case err := <-errA:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("restore A err = %v, want canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("restore A did not return after cancel")
	}
	ids := restoreIDs()
	if ids[idA] {
		t.Fatal("cancelled restore A must be removed from spokeWork")
	}
	if !ids[idB] {
		t.Fatalf("concurrent restore B of the same snapshot was removed by cancelling A; spokeWork=%v", ids)
	}
	select {
	case err := <-errB:
		t.Fatalf("restore B must still be in flight, returned %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	// B can still complete normally.
	if err := mod.HandleBackupReport(context.Background(), spokeID, port.BackupNodeReport{RunID: idB, Kind: string(dnode.WorkBackupRestore), Phase: "succeeded"}); err != nil {
		t.Fatalf("report B: %v", err)
	}
	select {
	case err := <-errB:
		if err != nil {
			t.Fatalf("restore B: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("restore B did not complete")
	}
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
		SecretSealed:      sealTargetSecret("tg-relay", []byte(`{"access_key":"AKIA","secret_key":"SECRET"}`)),
		TargetKeySealed:   sealTargetKey("tg-relay", targetKey),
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
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	run, _, err := mod.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, pol.SourceSpecJSON)
	if err != nil {
		t.Fatalf("startSpokePolicyRunAsync: %v", err)
	}

	items, err := mod.PendingBackupWork(ctx, spokeID)
	if err != nil || len(items) != 1 || items[0].Kind != string(dnode.WorkBackupRun) || items[0].JobID != run.ID {
		t.Fatalf("unexpected pending work: items=%+v err=%v", items, err)
	}

	// Grant for hub_relay MUST provide TargetKey for ACBK encryption and MUST NOT expose external credentials/config.
	grant, err := mod.HandleBackupGrant(ctx, spokeID, run.ID, string(dnode.WorkBackupRun))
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

	snaps := repo.ListSnapshots(t, pol.ID, false)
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
	_, doneCh, err := mod.StartSpokeRestore(ctx, snaps[0].ID, "", nil, nil, nil)
	if err != nil {
		t.Fatalf("StartSpokeRestore: %v", err)
	}
	if relay.pushCalls != 1 {
		t.Fatalf("expected 1 PushRestoreBlob call, got %d", relay.pushCalls)
	}
	rItems, err := mod.PendingBackupWork(ctx, spokeID)
	if err != nil || len(rItems) != 1 || rItems[0].Kind != string(dnode.WorkBackupRestore) {
		t.Fatalf("expected 1 WorkBackupRestore pending, got %+v err=%v", rItems, err)
	}
	rGrant, err := mod.HandleBackupGrant(ctx, spokeID, rItems[0].JobID, string(dnode.WorkBackupRestore))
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
		SecretSealed:      sealTargetSecret("tg-direct", targetSecret),
		TargetKeySealed:   sealTargetKey("tg-direct", targetKey),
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
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	// 1. Direct run succeeds.
	run, _, err := mod.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, pol.SourceSpecJSON)
	if err != nil {
		t.Fatalf("startSpokePolicyRunAsync: %v", err)
	}
	grant, err := mod.HandleBackupGrant(ctx, spokeID, run.ID, string(dnode.WorkBackupRun))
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
	snaps := repo.ListSnapshots(t, pol.ID, false)
	if len(snaps) != 1 || snaps[0].CiphertextBytes != 1024 {
		t.Fatalf("expected 1 direct snapshot, got %+v", snaps)
	}

	// 2. Direct run cancelled releases lease and marks run cancelled.
	run2, _, err := mod.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, pol.SourceSpecJSON)
	if err != nil {
		t.Fatalf("startSpokePolicyRunAsync(2): %v", err)
	}
	mod.cancelSpokeWorkEntry(run2.ID)
	got2 := repo.MustGetRun(t, run2.ID)
	ok := true
	if !ok || got2.State != dbackup.RunCancelled {
		t.Fatalf("expected run2 cancelled, got ok=%v state=%q", ok, got2.State)
	}
	if repo.HasLease(t, pol.ID) {
		t.Fatalf("expected lease to be released after cancel")
	}

	// 3. Direct target isolation invariant: refuses sharing with hub_control.
	if err := dbackup.ValidateTargetSharing(dbackup.TransferDirect, dbackup.SourceServiceDocker, []dbackup.SourceKind{dbackup.SourceHubControl}); err == nil {
		t.Fatalf("expected direct target sharing with hub_control to be rejected")
	}
}

func TestRunServiceRestoreRoutesToSpoke(t *testing.T) {
	t.Parallel()
	mod, repo, bs, relay := newSpokeMod(t)
	host := &recordingHostStream{}
	mod.HostStream = host
	ctx := context.Background()
	spokeID := "spoke-1"
	targetKey := bytes.Repeat([]byte{0x11}, 32)

	tg := dbackup.Target{
		ID: "tg-r", Name: "relay", Kind: dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"bkt","prefix":"p","addressing":"path"}`,
		SecretSealed:      sealTargetSecret("tg-r", []byte(`{"access_key_id":"AKIA","secret_access_key":"SECRET"}`)),
		TargetKeySealed:   sealTargetKey("tg-r", targetKey),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	node := spokeID
	pol := dbackup.Policy{
		ID: "pol-r", Name: "svc-pol", SourceKind: dbackup.SourceServiceDocker,
		SourceSpecJSON: `{"service_name":"web"}`, TargetID: tg.ID, NodeID: &node,
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)
	repo.MustInsertSnapshot(t, dbackup.Snapshot{
		ID: "snap-remote", PolicyID: pol.ID, TargetID: tg.ID, RunID: "run-x",
		ObjectKey: "p/inst/pol/snap.acbk", ManifestKey: "p/inst/pol/snap.manifest.json",
		CiphertextSHA256: "abc", CiphertextBytes: 3, CreatedAt: 1,
	})
	bs.objs["p/inst/pol/snap.acbk"] = []byte("cipher")

	done := make(chan struct{})
	go func() {
		defer close(done)
		// Simulate Spoke: wait for pending work, grant, report success.
		var jobID string
		wait.Eventually(t, "spoke restore work pending", func() bool {
			items, _ := mod.PendingBackupWork(ctx, spokeID)
			for _, it := range items {
				if it.Kind == string(dnode.WorkBackupRestore) {
					jobID = it.JobID
					return true
				}
			}
			return false
		})
		if _, err := mod.HandleBackupGrant(ctx, spokeID, jobID, string(dnode.WorkBackupRestore)); err != nil {
			t.Errorf("grant: %v", err)
			return
		}
		if err := mod.HandleBackupReport(ctx, spokeID, port.BackupNodeReport{
			RunID: jobID, Kind: string(dnode.WorkBackupRestore), Phase: "succeeded",
		}); err != nil {
			t.Errorf("report: %v", err)
		}
	}()

	res, err := mod.RunServiceRestore(ctx, port.ServiceRestoreRequest{
		ServiceName: "web", SnapshotID: "snap-remote",
	})
	<-done
	if err != nil {
		t.Fatalf("RunServiceRestore: %v", err)
	}
	if res.SnapshotID != "snap-remote" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if host.restoreCalls.Load() != 0 {
		t.Fatalf("Hub HostStream.StreamRestore must not be called for remote node; calls=%d", host.restoreCalls.Load())
	}
	if relay.pushCalls == 0 {
		t.Fatalf("expected hub_relay push to Spoke")
	}
}

func TestSpokeLeaseHardTimeoutReleasesLease(t *testing.T) {
	t.Parallel()
	mod, repo, _, _ := newSpokeMod(t)
	ctx := context.Background()
	spokeID := "spoke-1"
	targetKey := bytes.Repeat([]byte{0x11}, 32)
	tg := dbackup.Target{
		ID: "tg-to", Name: "to", Kind: dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"bkt","prefix":"p","addressing":"path"}`,
		TargetKeySealed:   sealTargetKey("tg-to", targetKey),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	node := spokeID
	pol := dbackup.Policy{
		ID: "pol-to", Name: "to-pol", SourceKind: dbackup.SourceServiceDocker,
		SourceSpecJSON: `{"service_name":"web"}`, TargetID: tg.ID, NodeID: &node,
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	prev := spokeWorkHardTimeout
	spokeWorkHardTimeout = 80 * time.Millisecond

	run, _, err := mod.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, pol.SourceSpecJSON)
	if err != nil {
		spokeWorkHardTimeout = prev
		t.Fatalf("start: %v", err)
	}
	entry, _ := getTypedWork[backupWork](&mod.spokes, run.ID)
	if entry == nil {
		spokeWorkHardTimeout = prev
		t.Fatal("missing spoke work entry")
	}
	waitErr := <-entry.doneCh
	spokeWorkHardTimeout = prev
	if waitErr == nil {
		t.Fatal("expected timeout error on doneCh")
	}
	got := repo.MustGetRun(t, run.ID)
	ok := true
	if !ok || got.State != dbackup.RunFailed || got.ErrorCode != "spoke_timeout" {
		t.Fatalf("expected spoke_timeout failure, got ok=%v %+v", ok, got)
	}
	if repo.HasLease(t, pol.ID) {
		t.Fatalf("lease must be released after hard timeout")
	}
}

func TestSpokeDispatchResetAllowsReclaim(t *testing.T) {
	t.Parallel()
	mod, repo, _, _ := newSpokeMod(t)
	ctx := context.Background()
	spokeID := "spoke-1"
	targetKey := bytes.Repeat([]byte{0x11}, 32)
	tg := dbackup.Target{
		ID: "tg-rd", Name: "rd", Kind: dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"bkt","prefix":"p","addressing":"path"}`,
		TargetKeySealed:   sealTargetKey("tg-rd", targetKey),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	node := spokeID
	pol := dbackup.Policy{
		ID: "pol-rd", Name: "rd-pol", SourceKind: dbackup.SourceServiceDocker,
		SourceSpecJSON: `{"service_name":"web"}`, TargetID: tg.ID, NodeID: &node,
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	run, _, err := mod.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, pol.SourceSpecJSON)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	items, err := mod.PendingBackupWork(ctx, spokeID)
	if err != nil || len(items) != 1 || items[0].JobID != run.ID {
		t.Fatalf("first pending: %v %+v", err, items)
	}
	// Sticky dispatched: second poll returns nothing.
	items2, _ := mod.PendingBackupWork(ctx, spokeID)
	if len(items2) != 0 {
		t.Fatalf("expected sticky dispatch, got %+v", items2)
	}
	// Session rebuild resets ungranted work.
	mod.ResetSpokeDispatch(spokeID)
	items3, _ := mod.PendingBackupWork(ctx, spokeID)
	if len(items3) != 1 || items3[0].JobID != run.ID {
		t.Fatalf("expected re-dispatch after reset, got %+v", items3)
	}
	// After grant, reset must NOT re-offer.
	if _, err := mod.HandleBackupGrant(ctx, spokeID, run.ID, string(dnode.WorkBackupRun)); err != nil {
		t.Fatalf("grant: %v", err)
	}
	mod.ResetSpokeDispatch(spokeID)
	items4, _ := mod.PendingBackupWork(ctx, spokeID)
	if len(items4) != 0 {
		t.Fatalf("granted work must not re-dispatch, got %+v", items4)
	}
}

func TestRunServiceRestoreRejectsTamperedBeforeHostWrite(t *testing.T) {
	t.Parallel()
	mod, repo, bs, _ := newSpokeMod(t)
	host := &recordingHostStream{}
	mod.HostStream = host
	mod.Codec = failDecodeCodec{err: errors.New("acbk: authentication failed")}
	ctx := context.Background()
	targetKey := bytes.Repeat([]byte{0x11}, 32)

	tg := dbackup.Target{
		ID: "tg-tamper", Name: "local", Kind: dbackup.TargetFilesystem,
		ConfigJSON:        `{"path":"/tmp/x","prefix":"p"}`,
		TargetKeySealed:   sealTargetKey("tg-tamper", targetKey),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPrivateAllowed,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	pol := dbackup.Policy{
		ID: "pol-tamper", Name: "local-pol", SourceKind: dbackup.SourceServiceDocker,
		SourceSpecJSON: `{"service_name":"web"}`, TargetID: tg.ID,
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)
	repo.MustInsertSnapshot(t, dbackup.Snapshot{
		ID: "snap-t", PolicyID: pol.ID, TargetID: tg.ID, RunID: "run-t",
		ObjectKey: "p/x.acbk", ManifestKey: "p/x.manifest.json",
		CiphertextSHA256: "x", CiphertextBytes: 8, CreatedAt: 1,
	})
	bs.objs["p/x.acbk"] = []byte("tampered")

	_, err := mod.RunServiceRestore(ctx, port.ServiceRestoreRequest{
		ServiceName: "web", SnapshotID: "snap-t",
	})
	if err == nil {
		t.Fatal("expected tampered restore to fail")
	}
	if host.restoreCalls.Load() != 0 {
		t.Fatalf("StreamRestore must not run when AEAD verify fails; calls=%d", host.restoreCalls.Load())
	}
}

func TestDecryptServiceACBKToTempCleansOnFailure(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x42}, 32)
	// Simulate partial plaintext written before trailing AEAD tag fails.
	codec := failDecodeCodec{err: errors.New("acbk: trailing AEAD tag mismatch")}
	tmpDir := t.TempDir()

	before, _ := os.ReadDir(tmpDir)
	_, err := codec.DecodeServiceToTempFile(bytes.NewReader([]byte("partial-ciphertext")), key, t.TempDir())
	if err == nil {
		t.Fatal("expected decode failure")
	}
	after, _ := os.ReadDir(tmpDir)
	// No new acbk-plain-* leftovers.
	count := func(entries []os.DirEntry) int {
		n := 0
		for _, e := range entries {
			if len(e.Name()) >= 11 && e.Name()[:11] == "acbk-plain-" {
				n++
			}
		}
		return n
	}
	if count(after) > count(before) {
		t.Fatalf("temp plaintext leaked after failed decode")
	}
}

type countingHostStreamer struct {
	calls int
}

func (c *countingHostStreamer) StreamBackup(_ context.Context, _ port.HostBackupStreamRequest) (io.ReadCloser, error) {
	c.calls++
	return io.NopCloser(bytes.NewReader([]byte("tar"))), nil
}

func (c *countingHostStreamer) StreamRestore(_ context.Context, _ port.HostRestoreStreamRequest, _ io.Reader) (string, error) {
	return "", nil
}

func TestLocalHostBackupNonAtomicCreateOnlyFailsRunAndReleasesLease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	repo := backupkit.NewSQLiteStore(t)
	tg := relayTarget("tg-sftp")
	tg.ConditionalCreate = dbackup.ConditionalRequired
	tg.TargetKeySealed = sealTargetKey("tg-sftp", []byte("tkey"))
	pol := dbackup.Policy{
		ID: "pol-nonatomic", Name: "local-nonatomic", SourceKind: dbackup.SourceServiceDocker,
		TargetID: tg.ID, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	host := &countingHostStreamer{}
	m := &Module{
		Store:      repo,
		Clock:      clk,
		IDs:        ids.Random{Clock: clk},
		Sealer:     &hostfake.Sealer{},
		Blobs:      fakeBlobFactory{store: nonAtomicBlobStore{BlobStore: newMemBlobStore()}},
		Codec:      fakeCodec{},
		HostStream: host,
	}
	_, err := localServiceBackupDriver{m: m}.Execute(ctx, resolvedServiceBackup{policy: pol, target: tg, installationID: "inst-test", spec: dbackup.SourceSpec{ServiceName: "nginx"}})
	if !errors.Is(err, port.ErrBlobPermanent) {
		t.Fatalf("Execute err = %v, want ErrBlobPermanent", err)
	}
	if host.calls != 0 {
		t.Fatalf("host stream started %d times before capability rejection", host.calls)
	}
	runs := repo.ListRuns(t, pol.ID)
	if len(runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(runs))
	}
	if runs[0].State == dbackup.RunRunning || runs[0].State != dbackup.RunFailed {
		t.Fatalf("run.State = %s, want failed", runs[0].State)
	}
	if runs[0].ErrorCode == "" {
		t.Fatal("failed run missing error code")
	}
	if repo.HasLease(t, pol.ID) {
		t.Fatal("policy lease leaked after capability rejection")
	}
	if p := repo.MustGetPolicy(t, pol.ID); p.ConsecutiveFailures != 1 {
		t.Fatalf("consecutive failures = %d, want 1", p.ConsecutiveFailures)
	}
}
