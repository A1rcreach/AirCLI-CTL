package backup

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func makeDirectFSTarget(id, dir string, nodeID *string) dbackup.Target {
	cfg, _ := json.Marshal(dbackup.FilesystemConfig{Path: dir})
	return dbackup.Target{
		ID:                id,
		Name:              id,
		Kind:              dbackup.TargetFilesystem,
		NodeID:            nodeID,
		ConfigJSON:        string(cfg),
		TransferMode:      dbackup.TransferDirect,
		NetworkScope:      dbackup.NetworkPrivateAllowed,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
		ProbeState:        dbackup.ProbeUnprobed,
	}
}

func TestTargetAccessHubLocalFilesystemDirectAllowed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	clk := hostfake.NewClock(now)
	repo := backupkit.NewSQLiteStore(t)
	dir := t.TempDir()
	hubNode := "hub-node-1"

	tg := makeDirectFSTarget("tg-hub-fs", dir, &hubNode)
	pol := dbackup.Policy{
		ID: "pol-hub-fs", Name: "hub-fs", SourceKind: dbackup.SourceHostPaths,
		NodeID: &hubNode, TargetID: tg.ID,
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, FailureAlertThreshold: 1, Enabled: true,
		ChainHeadSHA256: "m2", ChainAnchorSHA256: "m2",
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	// 1. Expired incomplete upload + pruned tombstone on Hub-local filesystem+direct -> MUST be cleaned by runGC.
	instID := repo.InstallationID(t)
	partRel := filepath.Join(instID, localPartPrefix+"old")
	partAbs := filepath.Join(dir, partRel)
	if err := os.MkdirAll(filepath.Dir(partAbs), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(partAbs, []byte("part"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := now.Add(-3 * time.Hour)
	_ = os.Chtimes(partAbs, oldTime, oldTime)

	tombRel := filepath.Join(instID, "tomb-1.json")
	tombAbs := filepath.Join(dir, tombRel)
	if err := os.WriteFile(tombAbs, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	delAt := oldTime.Unix()
	tombKey := filepath.ToSlash(tombRel)
	repo.MustInsertSnapshot(t, dbackup.Snapshot{
		ID: "s-old-tomb", PolicyID: pol.ID, TargetID: tg.ID,
		ObjectKey: "inst-test/old.acbk", ManifestKey: "inst-test/old.manifest.json",
		ManifestSHA256: "m1", PrevManifestSHA256: hashchain.Genesis,
		DeletedAt: &delAt, TombstoneKey: &tombKey, CreatedAt: oldTime.Unix(),
	})
	// Live snapshot on disk for snapshotDelete & retention tests.
	delObjRel := filepath.Join(instID, "live.acbk")
	delObjAbs := filepath.Join(dir, delObjRel)
	if err := os.WriteFile(delObjAbs, []byte("cipher-live"), 0o600); err != nil {
		t.Fatal(err)
	}
	repo.MustInsertSnapshot(t, dbackup.Snapshot{
		ID: "s-live", PolicyID: pol.ID, TargetID: tg.ID,
		ObjectKey: filepath.ToSlash(delObjRel), ManifestKey: "inst-test/live.manifest.json",
		ManifestSHA256: "m2", PrevManifestSHA256: "m1",
		VerifyState: dbackup.VerifyUnverified, CreatedAt: now.Unix(),
	})

	fac := &fsDirFactory{}
	m := &Module{
		Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, Sealer: &hostfake.Sealer{},
		Blobs: fac, Codec: fakeCodec{},
		LocalNodeID: func() string { return hubNode },
		spokes:      spokeRegistry{work: map[string]spokeWork{}},
	}

	// GC cleans both stale part and tombstone on Hub-local filesystem+direct.
	m.runGC(ctx)
	if _, err := os.Stat(partAbs); !os.IsNotExist(err) {
		t.Fatalf("expected Hub-local incomplete upload removed, stat err = %v", err)
	}
	if _, err := os.Stat(tombAbs); !os.IsNotExist(err) {
		t.Fatalf("expected Hub-local tombstone removed, stat err = %v", err)
	}

	// targetProbe succeeds on Hub-local filesystem+direct.
	res, err := m.targets().probe(module.TypedCall[api.BackupIDParams]{Call: &module.Call{Ctx: ctx}, Params: &api.BackupIDParams{ID: tg.ID}})
	if err != nil {
		t.Fatalf("targetProbe on Hub-local target failed: %v", err)
	}
	pr := res.(api.BackupTargetProbeResult)
	if !pr.Reachable || pr.ProbeState != string(dbackup.ProbePassed) {
		t.Fatalf("unexpected probe result: %+v", pr)
	}

	// verifySnapshotIntegrity opens the Hub-local store (even if fakeCodec/manifest check fails, it must NOT return ErrSpokeLocalTarget).
	opensBeforeVerify := fac.openCount(tg.ID)
	if _, verr := m.verifySnapshotIntegrity(ctx, "s-live"); errors.Is(verr, ErrSpokeLocalTarget) {
		t.Fatalf("verifySnapshotIntegrity on Hub-local target unexpectedly returned ErrSpokeLocalTarget")
	}
	if fac.openCount(tg.ID) <= opensBeforeVerify {
		t.Fatalf("expected verifySnapshotIntegrity to open Hub-local target store")
	}

	// snapshotDelete succeeds on Hub-local filesystem+direct.
	if _, err := m.snapshots().delete(module.TypedCall[api.BackupIDParams]{Call: &module.Call{Ctx: ctx}, Params: &api.BackupIDParams{ID: "s-live"}}); err != nil {
		t.Fatalf("snapshotDelete on Hub-local target failed: %v", err)
	}
	if _, err := os.Stat(delObjAbs); !os.IsNotExist(err) {
		t.Fatalf("expected Hub-local snapshot object deleted, stat err = %v", err)
	}
	if repo.MustGetSnapshot(t, "s-live").DeletedAt == nil {
		t.Fatal("expected snapshot marked deleted in repo")
	}

	// finalizeSpokeBackupSuccess retention opens Hub-local filesystem+direct and prunes older snapshots.
	oldRetRel := filepath.Join(instID, "ret-old.acbk")
	oldRetAbs := filepath.Join(dir, oldRetRel)
	if err := os.WriteFile(oldRetAbs, []byte("old-ret"), 0o600); err != nil {
		t.Fatal(err)
	}
	repo.MustInsertSnapshot(t, dbackup.Snapshot{
		ID: "s-ret-old", PolicyID: pol.ID, TargetID: tg.ID,
		ObjectKey: filepath.ToSlash(oldRetRel), ManifestKey: "inst-test/ret-old.manifest.json",
		ManifestSHA256: "m-ret-old", PrevManifestSHA256: "m2", CreatedAt: now.Add(-time.Hour).Unix(),
	})
	run := seedSpokeRun(t, repo, pol, "run-hub-ret", "tok-hub-ret", now, dbackup.RunRunning)
	entry := &workEntry[backupWork]{
		id: run.ID, nodeID: hubNode, doneCh: make(chan error, 1),
		payload: backupWork{
			snapshotID: "s-ret-new", objectKey: "inst-test/ret-new.acbk",
			manifestKey: "inst-test/ret-new.manifest.json", policy: pol, target: tg, run: run,
			installationID: "inst-test",
		},
	}
	m.spokes.putWork(entry.id, entry)
	if err := m.finalizeSpokeBackupSuccess(ctx, entry, "m-ret-new", "cipher-new", 64); err != nil {
		t.Fatalf("finalizeSpokeBackupSuccess failed: %v", err)
	}
	if _, err := os.Stat(oldRetAbs); !os.IsNotExist(err) {
		t.Fatalf("expected retention to delete old snapshot on Hub-local target, stat err = %v", err)
	}
}

func TestTargetAccessRemoteSpokeFilesystemDirectSealed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	clk := hostfake.NewClock(now)
	repo := backupkit.NewSQLiteStore(t)
	// Same path happens to exist on the Hub with precious files that MUST NOT be touched!
	dir := t.TempDir()
	spokeNode := "spoke-remote-1"
	hubNode := "hub-node-1"

	tg := makeDirectFSTarget("tg-spoke-fs", dir, &spokeNode)
	pol := dbackup.Policy{
		ID: "pol-spoke-fs", Name: "spoke-fs", SourceKind: dbackup.SourceHostPaths,
		NodeID: &spokeNode, TargetID: tg.ID,
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, FailureAlertThreshold: 1, Enabled: true,
		ChainHeadSHA256: "m2", ChainAnchorSHA256: "m2",
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	// Place files on Hub at the colliding path.
	partAbs := filepath.Join(dir, "inst-test", localPartPrefix+"colliding")
	tombAbs := filepath.Join(dir, "inst-test", "tomb-spoke.json")
	objAbs := filepath.Join(dir, "inst-test", "snap.acbk")
	for _, p := range []string{partAbs, tombAbs, objAbs} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("hub-file"), 0o600); err != nil {
			t.Fatal(err)
		}
		oldTime := now.Add(-3 * time.Hour)
		_ = os.Chtimes(p, oldTime, oldTime)
	}
	delAt := now.Add(-3 * time.Hour).Unix()
	tombKey := "inst-test/tomb-spoke.json"
	repo.MustInsertSnapshot(t, dbackup.Snapshot{
		ID: "s-tomb", PolicyID: pol.ID, TargetID: tg.ID,
		ObjectKey: "inst-test/old.acbk", ManifestKey: "inst-test/old.manifest.json",
		ManifestSHA256: "m1", PrevManifestSHA256: hashchain.Genesis,
		DeletedAt: &delAt, TombstoneKey: &tombKey, CreatedAt: delAt,
	})
	repo.MustInsertSnapshot(t, dbackup.Snapshot{
		ID: "s-live", PolicyID: pol.ID, TargetID: tg.ID,
		ObjectKey: "inst-test/snap.acbk", ManifestKey: "inst-test/snap.manifest.json",
		ManifestSHA256: "m2", PrevManifestSHA256: "m1",
		VerifyState: dbackup.VerifyUnverified, CreatedAt: now.Unix(),
	})

	fac := &fsDirFactory{}
	notifier := &recordingNotifier{}
	m := &Module{
		Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, Sealer: &hostfake.Sealer{},
		Blobs: fac, Codec: fakeCodec{}, Notifier: notifier,
		LocalNodeID: func() string { return hubNode },
		spokes:      spokeRegistry{work: map[string]spokeWork{}},
	}

	// 1. runGC skips completely.
	m.runGC(ctx)

	// 2. verifySnapshotIntegrity returns fault.Conflict and does NOT pollute VerifyState or emit alerts.
	gotSnap, err := m.verifySnapshotIntegrity(ctx, "s-live")
	if !errors.Is(err, ErrSpokeLocalTarget) || !errors.Is(err, fault.Conflict) {
		t.Fatalf("verifySnapshotIntegrity err = %v, want ErrSpokeLocalTarget (Conflict)", err)
	}
	liveSnap := repo.MustGetSnapshot(t, "s-live")
	if gotSnap.VerifyState != dbackup.VerifyUnverified || liveSnap.VerifyState != dbackup.VerifyUnverified {
		t.Fatalf("verify_state polluted: got %q repo %q", gotSnap.VerifyState, liveSnap.VerifyState)
	}

	// 3. startPolicyVerifyAsync rejects with ErrSpokeLocalTarget without creating a failed run.
	if _, err := m.startPolicyVerifyAsync(ctx, pol, tg, nil); !errors.Is(err, ErrSpokeLocalTarget) {
		t.Fatalf("startPolicyVerifyAsync err = %v, want ErrSpokeLocalTarget", err)
	}

	// 4. snapshotDelete returns fault.Conflict without deleting DB row or Hub file.
	if _, err := m.snapshots().delete(module.TypedCall[api.BackupIDParams]{Call: &module.Call{Ctx: ctx}, Params: &api.BackupIDParams{ID: "s-live"}}); !errors.Is(err, ErrSpokeLocalTarget) || !errors.Is(err, fault.Conflict) {
		t.Fatalf("snapshotDelete err = %v, want ErrSpokeLocalTarget (Conflict)", err)
	}
	if repo.MustGetSnapshot(t, "s-live").DeletedAt != nil {
		t.Fatal("snapshotDelete must not mark spoke-local snapshot deleted")
	}

	// 5. targetProbe returns fault.Conflict without mutating ProbeState or alerting.
	if _, err := m.targets().probe(module.TypedCall[api.BackupIDParams]{Call: &module.Call{Ctx: ctx}, Params: &api.BackupIDParams{ID: tg.ID}}); !errors.Is(err, ErrSpokeLocalTarget) || !errors.Is(err, fault.Conflict) {
		t.Fatalf("targetProbe err = %v, want ErrSpokeLocalTarget (Conflict)", err)
	}
	if gotTg := repo.MustGetTarget(t, tg.ID); gotTg.ProbeState != dbackup.ProbeUnprobed {
		t.Fatalf("targetProbe mutated ProbeState to %q", gotTg.ProbeState)
	}

	// 6. finalizeSpokeBackupSuccess skips retention on Spoke-local target.
	run := seedSpokeRun(t, repo, pol, "run-spoke", "tok-spoke", now, dbackup.RunRunning)
	entry := &workEntry[backupWork]{
		id: run.ID, nodeID: spokeNode, doneCh: make(chan error, 1),
		payload: backupWork{
			snapshotID: "s-new", objectKey: "inst-test/new.acbk",
			manifestKey: "inst-test/new.manifest.json", policy: pol, target: tg, run: run,
			installationID: "inst-test",
		},
	}
	m.spokes.putWork(entry.id, entry)
	if err := m.finalizeSpokeBackupSuccess(ctx, entry, "m3", "cipher-3", 64); err != nil {
		t.Fatalf("finalizeSpokeBackupSuccess failed: %v", err)
	}

	// Global invariants: zero opens, all colliding Hub files intact, zero alerts emitted.
	if n := fac.openCount(tg.ID); n != 0 {
		t.Fatalf("BlobStoreFactory.Open called %d times for spoke-local target, want 0", n)
	}
	for _, p := range []string{partAbs, tombAbs, objAbs} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("colliding Hub file %s was damaged: %v", p, err)
		}
	}
	for _, sig := range notifier.snapshot() {
		if sig.State == "firing" {
			t.Fatalf("unexpected firing alert emitted for spoke-local target: %+v", sig)
		}
	}
}

func TestTargetAccessUnboundFilesystemDirectDefaultDeny(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	repo := backupkit.NewSQLiteStore(t)
	dir := t.TempDir()
	local := "local"
	tg := makeDirectFSTarget("tg-unbound", dir, &local)
	repo.MustInsertTarget(t, tg)

	fac := &fsDirFactory{}
	m := &Module{
		Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, Sealer: &hostfake.Sealer{},
		Blobs: fac, Codec: fakeCodec{},
		LocalNodeID: func() string { return "hub-1" },
	}

	if _, err := m.targets().probe(module.TypedCall[api.BackupIDParams]{Call: &module.Call{Ctx: ctx}, Params: &api.BackupIDParams{ID: tg.ID}}); !errors.Is(err, ErrSpokeLocalTarget) || !errors.Is(err, fault.Conflict) {
		t.Fatalf("unbound filesystem+direct targetProbe err = %v, want ErrSpokeLocalTarget (Conflict)", err)
	}
	if _, err := m.authorizeHubTarget(tg, scopeHubRelay{}); !errors.Is(err, ErrSpokeLocalTarget) {
		t.Fatalf("scopeHubRelay on filesystem+direct err = %v, want ErrSpokeLocalTarget", err)
	}
	if n := fac.openCount(tg.ID); n != 0 {
		t.Fatalf("BlobStoreFactory.Open called %d times, want 0", n)
	}
}
