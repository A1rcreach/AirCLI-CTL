package backup

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
)

func TestVerifyRejectsEmptyPrevManifest(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Unix(1766700000, 0)}
	repo := backupkit.NewSQLiteStore(t)
	bs := newRichBlobStore()
	notif := &recordingNotifier{}
	aud := &recordingAuditor{}

	tg := dbackup.Target{
		ID: "tg-1", Name: "t1", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	pol := dbackup.Policy{
		ID: "p-1", Name: "pol", SourceKind: dbackup.SourceHubControl, TargetID: "tg-1",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":2,"min_keep":1}`, FailureAlertThreshold: 1, Enabled: true,
	}
	repo.MustInsertPolicy(t, pol)

	// Tampered snapshot whose PrevManifestSHA256 is empty string "" instead of Genesis.
	bad := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s-empty-prev", "", 1766700100)
	m := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, Blobs: bs, Codec: newRealCodec(), Notifier: notif, Audit: aud}

	got, err := m.verifySnapshotIntegrity(ctx, bad.ID)
	if err == nil {
		t.Fatal("expected verifySnapshotIntegrity to reject empty PrevManifestSHA256")
	}
	if got.VerifyState != dbackup.VerifyFailed {
		t.Fatalf("VerifyState = %s, want %s", got.VerifyState, dbackup.VerifyFailed)
	}
}

func TestVerifyAnchorMonotonicAndSameSecondAndTargetIsolated(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Unix(1766700000, 0)}
	repo := backupkit.NewSQLiteStore(t)
	bs := newRichBlobStore()

	tgOld := dbackup.Target{
		ID: "tg-old", Name: "old", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp/old"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	tgNew := dbackup.Target{
		ID: "tg-new", Name: "new", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp/new"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	repo.MustInsertTarget(t, tgOld)
	repo.MustInsertTarget(t, tgNew)

	pol := dbackup.Policy{
		ID: "p-1", Name: "pol", SourceKind: dbackup.SourceHubControl, TargetID: "tg-new",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":2,"min_keep":1}`, FailureAlertThreshold: 1, Enabled: true,
	}
	repo.MustInsertPolicy(t, pol)

	// Old target snapshot created earlier must NOT pollute tg-new's anchor.
	_ = putTestSnapshot(t, bs, repo, "p-1", "tg-old", "s-old-target", hashchain.Genesis, 1766600000)

	// Same-second dual snapshots on tg-new: s1 (prev=Genesis) -> s2 (prev=s1), both at t=1766700100.
	s1 := putTestSnapshot(t, bs, repo, "p-1", "tg-new", "s1", hashchain.Genesis, 1766700100)
	s2 := putTestSnapshot(t, bs, repo, "p-1", "tg-new", "s2", s1.ManifestSHA256, 1766700100)

	m := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, Blobs: bs, Codec: newRealCodec()}

	if _, err := m.verifySnapshotIntegrity(ctx, s2.ID); err != nil {
		t.Fatalf("verify s2: %v", err)
	}
	// Oldest alive snapshot on tg-new is s1 (whose prev is Genesis), NEVER s2 (whose prev is s1).
	if got := repo.MustGetPolicy(t, "p-1").ChainAnchorSHA256; got != hashchain.Genesis {
		t.Fatalf("ChainAnchorSHA256 = %q, want Genesis %q (must select s1, not s2)", got, hashchain.Genesis)
	}

	// Delete s1 (with tombstone) and verify s2 -> anchor advances monotonically to s1.ManifestSHA256.
	if err := m.deleteSnapshotAtomic(ctx, bs, s1, "", "inst-test", "retention"); err != nil {
		t.Fatalf("delete s1: %v", err)
	}
	if _, err := m.verifySnapshotIntegrity(ctx, s2.ID); err != nil {
		t.Fatalf("verify s2 after deleting s1: %v", err)
	}
	if got := repo.MustGetPolicy(t, "p-1").ChainAnchorSHA256; got != s1.ManifestSHA256 {
		t.Fatalf("ChainAnchorSHA256 = %q, want %q", got, s1.ManifestSHA256)
	}

	// Simulate stale concurrent verifier finishing with an older snapshot s1/old pol copy:
	// ChainAnchorSHA256 MUST NOT regress back to Genesis.
	s3 := putTestSnapshot(t, bs, repo, "p-1", "tg-new", "s3", s2.ManifestSHA256, 1766700200)
	if err := m.deleteSnapshotAtomic(ctx, bs, s2, "", "inst-test", "retention"); err != nil {
		t.Fatalf("delete s2: %v", err)
	}
	if _, err := m.verifySnapshotIntegrity(ctx, s3.ID); err != nil {
		t.Fatalf("verify s3: %v", err)
	}
	if got := repo.MustGetPolicy(t, "p-1").ChainAnchorSHA256; got != s2.ManifestSHA256 {
		t.Fatalf("ChainAnchorSHA256 = %q, want %q", got, s2.ManifestSHA256)
	}

	// Deleted snapshot s2 must be rejected by TransitionBackupSnapshotVerify (deleted_at IS NULL).
	stalePol := pol
	stalePol.ChainAnchorSHA256 = hashchain.Genesis
	if _, err := m.recordVerifyOutcome(ctx, stalePol, tgNew, s2, dbackup.VerifyIntegrity, nil); err == nil {
		t.Fatal("expected recordVerifyOutcome on deleted snapshot s2 to be rejected")
	}
	// Replay recordVerifyOutcome using stale pol (anchor=Genesis) and alive snap s3:
	// DB anchor is already s2.ManifestSHA256 so it MUST NOT regress.
	if _, err := m.recordVerifyOutcome(ctx, stalePol, tgNew, s3, dbackup.VerifyIntegrity, nil); err != nil {
		t.Fatalf("stale recordVerifyOutcome on alive s3: %v", err)
	}
	if got := repo.MustGetPolicy(t, "p-1").ChainAnchorSHA256; got != s2.ManifestSHA256 {
		t.Fatalf("ChainAnchorSHA256 regressed to %q, want %q", got, s2.ManifestSHA256)
	}
}

func TestGCPrunedTombstonesBrokenChainAbortsAndSecondGCNoDuplicateDelete(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Unix(1766700000, 0)}
	repo := backupkit.NewSQLiteStore(t)
	bs := newRichBlobStore()
	aud := &recordingAuditor{}

	tg := dbackup.Target{
		ID: "tg-1", Name: "t1", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	pol := dbackup.Policy{
		ID: "p-1", Name: "pol", SourceKind: dbackup.SourceHubControl, TargetID: "tg-1",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, FailureAlertThreshold: 1, Enabled: true,
	}
	repo.MustInsertPolicy(t, pol)

	s1 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s1", hashchain.Genesis, 1766700100)
	s2 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s2", s1.ManifestSHA256, 1766700200)
	s3 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s3", s2.ManifestSHA256, 1766700300)

	m := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, Blobs: bs, Codec: newRealCodec(), Audit: aud}
	if err := m.deleteSnapshotAtomic(ctx, bs, s1, "", "inst-test", "retention"); err != nil {
		t.Fatalf("delete s1: %v", err)
	}
	if err := m.deleteSnapshotAtomic(ctx, bs, s2, "", "inst-test", "retention"); err != nil {
		t.Fatalf("delete s2: %v", err)
	}
	tomb1Key := *repo.MustGetSnapshot(t, s1.ID).TombstoneKey
	tomb2Key := *repo.MustGetSnapshot(t, s2.ID).TombstoneKey

	// 1. Broken chain (ChainHead points to nonexistent manifest): MUST NOT delete any tombstone.
	p := repo.MustGetPolicy(t, "p-1")
	p.ChainHeadSHA256 = "deadbeef-missing-head"
	p.ChainAnchorSHA256 = s1.ManifestSHA256
	repo.MustUpdatePolicy(t, p)

	m.gcPrunedTombstones(ctx, p, tg)
	if _, found, _ := bs.Head(ctx, tomb1Key); !found {
		t.Fatal("broken chain must not delete tomb1")
	}
	if _, found, _ := bs.Head(ctx, tomb2Key); !found {
		t.Fatal("broken chain must not delete tomb2")
	}

	// 2. Valid chain (head=s3 -> s2 -> anchor=s1): tomb2 is needed, tomb1 is older than anchor and pruned once.
	p.ChainHeadSHA256 = s3.ManifestSHA256
	p.ChainAnchorSHA256 = s1.ManifestSHA256
	repo.MustUpdatePolicy(t, p)
	bs.deleteOrder = nil

	m.gcPrunedTombstones(ctx, p, tg)
	if _, found, _ := bs.Head(ctx, tomb1Key); found {
		t.Fatal("expected tomb1 deleted on valid chain")
	}
	if _, found, _ := bs.Head(ctx, tomb2Key); !found {
		t.Fatal("expected tomb2 preserved because it is between head and anchor")
	}
	if repo.MustGetSnapshot(t, s1.ID).TombstoneKey != nil {
		t.Fatal("expected s1.TombstoneKey cleared in DB after GC delete")
	}
	if len(bs.deleteOrder) != 1 || bs.deleteOrder[0] != tomb1Key {
		t.Fatalf("first GC deleteOrder = %v, want [%s]", bs.deleteOrder, tomb1Key)
	}
	auditsAfterFirst := 0
	for _, r := range aud.snapshot() {
		if r.Op == "backup.gc.tombstone" {
			auditsAfterFirst++
		}
	}
	if auditsAfterFirst != 1 {
		t.Fatalf("tombstone audits after first GC = %d, want 1", auditsAfterFirst)
	}

	// 3. Second GC MUST NOT call Delete again or append duplicate backup.gc.tombstone audit.
	bs.deleteOrder = nil
	m.gcPrunedTombstones(ctx, p, tg)
	if len(bs.deleteOrder) != 0 {
		t.Fatalf("second GC must not re-delete tombstones, got %v", bs.deleteOrder)
	}
	auditsAfterSecond := 0
	for _, r := range aud.snapshot() {
		if r.Op == "backup.gc.tombstone" {
			auditsAfterSecond++
		}
	}
	if auditsAfterSecond != 1 {
		t.Fatalf("tombstone audits after second GC = %d, want 1 (no duplicate)", auditsAfterSecond)
	}
}

func TestGCProtectsActiveRunAndRecursiveTempDirMtime(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	clk := &fakeClock{now: now}
	repo := backupkit.NewSQLiteStore(t)
	bs := newRichBlobStore()

	tg := dbackup.Target{
		ID: "tg-1", Name: "t1", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	pol := dbackup.Policy{
		ID: "p-1", Name: "pol", SourceKind: dbackup.SourceHubControl, TargetID: "tg-1",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, FailureAlertThreshold: 1, Enabled: true,
	}
	repo.MustInsertPolicy(t, pol)

	// Insert 205 completed runs + 1 active running run on p-1.
	pid := pol.ID
	for i := range 205 {
		repo.MustInsertRun(t, dbackup.Run{
			ID: "done-" + ids.Random{Clock: clk}.New(), PolicyID: &pid, State: dbackup.RunSucceeded,
			CreatedAt: now.Add(-time.Duration(i+1) * time.Minute).Unix(),
		})
	}
	repo.MustInsertRun(t, dbackup.Run{
		ID: "active-run", PolicyID: &pid, State: dbackup.RunRunning, CreatedAt: now.Add(-3 * time.Hour).Unix(),
	})

	bs.incomplete = []port.IncompleteUpload{
		{Key: "inst-test/p-1/snapshots/in-flight.acbk", UploadID: "up-active", InitiatedAt: now.Add(-2 * time.Hour)},
	}
	m := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, Blobs: bs, Codec: newRealCodec()}
	m.runGC(ctx)
	if len(bs.aborted) != 0 {
		t.Fatalf("expected active run to protect target uploads from abort, got aborted=%+v", bs.aborted)
	}

	// Recursive mtime check on gcLocalTempDir: parent dir is old, but nested file is fresh -> must NOT delete.
	tmpDir := t.TempDir()
	activeDir := filepath.Join(tmpDir, "hub-backup-active")
	nestedDir := filepath.Join(activeDir, "sub")
	_ = os.MkdirAll(nestedDir, 0o700)
	nestedFile := filepath.Join(nestedDir, "chunk.bin")
	_ = os.WriteFile(nestedFile, []byte("writing"), 0o600)
	oldTime := now.Add(-3 * time.Hour)
	freshTime := now.Add(-5 * time.Minute)
	_ = os.Chtimes(nestedFile, freshTime, freshTime)
	_ = os.Chtimes(nestedDir, oldTime, oldTime)
	_ = os.Chtimes(activeDir, oldTime, oldTime)

	m.gcLocalTempDir(ctx, tmpDir, now)
	if _, err := os.Stat(nestedFile); err != nil {
		t.Fatalf("expected temp dir with fresh nested file to be preserved, err=%v", err)
	}
}

type failingProbeBlobStore struct {
	*richBlobStore
	probeErr error
}

func (f *failingProbeBlobStore) Open(_ context.Context, _ dbackup.Target, _ []byte) (port.BlobStore, error) {
	return f, nil
}

func (f *failingProbeBlobStore) Probe(_ context.Context) (port.ProbeReport, error) {
	return port.ProbeReport{Reachable: false, Detail: f.probeErr.Error()}, f.probeErr
}

func TestTargetAlertLifecycleAndProbeGuard(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Unix(1766700000, 0)}
	repo := backupkit.NewSQLiteStore(t)
	notif := &recordingNotifier{}
	bs := &failingProbeBlobStore{richBlobStore: newRichBlobStore(), probeErr: errors.New("connection refused")}

	m := &Module{
		Store:    repo,
		Clock:    clk,
		IDs:      ids.Random{Clock: clk},
		Blobs:    bs,
		Notifier: notif,
		sched:    schedulerState{lcState: stateActive},
	}

	tg1 := dbackup.Target{
		ID: "tg-1", Name: "t1", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp/t1"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	tg2 := dbackup.Target{
		ID: "tg-2", Name: "t2", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp/t2"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	repo.MustInsertTarget(t, tg1)
	repo.MustInsertTarget(t, tg2)

	// 1. targetProbe on tg-1 with NO enabled bound policies -> MUST NOT emit backup.target.unreachable.
	if _, err := m.targetProbe(module.TypedCall[api.BackupIDParams]{Call: &module.Call{Ctx: ctx}, Params: &api.BackupIDParams{ID: "tg-1"}}); err != nil {
		t.Fatalf("targetProbe unbound: %v", err)
	}
	for _, s := range notif.snapshot() {
		if s.Topic == api.TopicBackupTargetUnreachable && s.State == dn.StateFiring {
			t.Fatalf("unexpected firing target.unreachable for unbound target: %+v", s)
		}
	}

	// Bind an enabled policy to tg-1 (and set active recovery key for policyUpdate prereq).
	repo.MustInsertRecoveryKey(t, dbackup.RecoveryKey{
		ID: "rk-1", Fingerprint: "fp-1", PubX25519: make([]byte, 32), Active: true, CreatedAt: clk.Now().Unix(),
	})
	pol := dbackup.Policy{
		ID: "p-1", Name: "pol", SourceKind: dbackup.SourceHubControl, TargetID: "tg-1",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":2,"min_keep":1}`, RestoreDrillDays: 0, FailureAlertThreshold: 1, Enabled: true,
	}
	repo.MustInsertPolicy(t, pol)

	// 2. targetProbe on tg-1 with enabled bound policy -> emits backup.target.unreachable.
	if _, err := m.targetProbe(module.TypedCall[api.BackupIDParams]{Call: &module.Call{Ctx: ctx}, Params: &api.BackupIDParams{ID: "tg-1"}}); err != nil {
		t.Fatalf("targetProbe bound: %v", err)
	}
	fired := false
	for _, s := range notif.snapshot() {
		if s.Topic == api.TopicBackupTargetUnreachable && s.State == dn.StateFiring && s.DedupeKey == backupTargetUnreachableKey("tg-1") {
			fired = true
		}
	}
	if !fired {
		t.Fatal("expected backup.target.unreachable firing alert for target with enabled policy")
	}

	// 3. Switch policy target from tg-1 to tg-2 -> old target tg-1 has no enabled policies -> resolves tg-1 alerts.
	enabledTrue := true
	drillZero := 0
	threshOne := 1
	if _, err := m.policyUpdate(module.TypedCall[api.BackupPolicyUpdateParams]{Call: &module.Call{
		Ctx: ctx,
	}, Params: &api.BackupPolicyUpdateParams{
		ID: "p-1", Name: "pol", SourceSpec: json.RawMessage(`{}`), TargetID: "tg-2",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: string(dbackup.MisfireSkip),
		Retention:        json.RawMessage(`{"keep_last":2,"min_keep":1}`),
		RestoreDrillDays: &drillZero, FailureAlertThreshold: &threshOne, Enabled: &enabledTrue,
	},
	}); err != nil {
		t.Fatalf("policyUpdate switch target: %v", err)
	}
	resolvedOld := false
	for _, s := range notif.snapshot() {
		if s.State == dn.StateResolved && s.DedupeKey == backupTargetUnreachableKey("tg-1") {
			resolvedOld = true
		}
	}
	if !resolvedOld {
		t.Fatal("expected old target tg-1 alert resolved after policy switched to tg-2")
	}

	// 4. Disable tg-2 via targetUpdate -> resolves both tg-2 and bound policy p-1 alerts.
	beforeCount := len(notif.snapshot())
	enabledFalse := false
	if _, err := m.targetUpdate(module.TypedCall[api.BackupTargetUpdateParams]{Call: &module.Call{
		Ctx: ctx,
	}, Params: &api.BackupTargetUpdateParams{
		ID: "tg-2", Name: "t2", Config: json.RawMessage(`{"path":"/tmp/t2"}`),
		TransferMode: string(dbackup.TransferHubRelay), NetworkScope: string(dbackup.NetworkPublic),
		ConditionalCreate: string(dbackup.ConditionalRequired), RetentionLock: json.RawMessage(`{"mode":"none"}`),
		SecretAction: "keep", Enabled: enabledFalse,
	},
	}); err != nil {
		t.Fatalf("targetUpdate disable tg-2: %v", err)
	}
	afterDisable := notif.snapshot()[beforeCount:]
	resolvedKeys := map[string]bool{}
	for _, s := range afterDisable {
		if s.State == dn.StateResolved {
			resolvedKeys[s.DedupeKey] = true
		}
	}
	for _, want := range []string{
		backupTargetUnreachableKey("tg-2"),
		backupGCFailedKey("tg-2"),
		backupRunFailedKey("p-1"),
		backupVerifyFailedKey("p-1"),
	} {
		if !resolvedKeys[want] {
			t.Fatalf("expected alert %q resolved when disabling tg-2, got %+v", want, resolvedKeys)
		}
	}

	// 5. Delete tg-1 via targetDelete -> resolves tg-1 target-level alerts.
	beforeDel := len(notif.snapshot())
	if _, err := m.targetDelete(module.TypedCall[api.BackupIDParams]{Call: &module.Call{Ctx: ctx}, Params: &api.BackupIDParams{ID: "tg-1"}}); err != nil {
		t.Fatalf("targetDelete tg-1: %v", err)
	}
	afterDel := notif.snapshot()[beforeDel:]
	delResolved := map[string]bool{}
	for _, s := range afterDel {
		if s.State == dn.StateResolved {
			delResolved[s.DedupeKey] = true
		}
	}
	if !delResolved[backupTargetUnreachableKey("tg-1")] || !delResolved[backupGCFailedKey("tg-1")] {
		t.Fatalf("expected tg-1 alerts resolved on targetDelete, got %+v", delResolved)
	}
}

type leaseObservingBlobStore struct {
	*richBlobStore
	onDelete func(key string)
}

func (l *leaseObservingBlobStore) Open(_ context.Context, _ dbackup.Target, _ []byte) (port.BlobStore, error) {
	return l, nil
}

func (l *leaseObservingBlobStore) Delete(ctx context.Context, key string) error {
	if l.onDelete != nil {
		l.onDelete(key)
	}
	return l.richBlobStore.Delete(ctx, key)
}

func TestApplyRetentionRunsInsidePolicyLease(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	repo := backupkit.NewSQLiteStore(t)

	tg := dbackup.Target{
		ID: "tg-1", Name: "t1", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	pol := dbackup.Policy{
		ID: "p-1", Name: "spoke-pol", SourceKind: dbackup.SourceHostPaths, TargetID: "tg-1",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, FailureAlertThreshold: 1, Enabled: true,
	}
	repo.MustInsertPolicy(t, pol)

	base := newRichBlobStore()
	leaseHeldDuringDelete := false
	bs := &leaseObservingBlobStore{
		richBlobStore: base,
		onDelete: func(key string) {
			if repo.HasLease(t, pol.ID) {
				leaseHeldDuringDelete = true
			}
		},
	}

	// Older snapshot that retention (keep_last=1) will delete once the new snapshot commits.
	_ = putTestSnapshot(t, base, repo, "p-1", "tg-1", "s-old", hashchain.Genesis, clk.Now().Add(-2*time.Hour).Unix())

	pid := pol.ID
	run := dbackup.Run{
		ID: "run-1", PolicyID: &pid, PolicyName: pol.Name, State: dbackup.RunRunning,
		LeaseToken: "tok-1", CreatedAt: clk.Now().Unix(),
	}
	repo.MustInsertRun(t, run)
	repo.MustAcquireLease(t, dbackup.Lease{
		PolicyID: pol.ID, RunID: run.ID, LeaseToken: run.LeaseToken, LeasedUntil: clk.Now().Add(2 * time.Minute).Unix(),
	})

	m := &Module{
		Store:  repo,
		Clock:  clk,
		IDs:    ids.Random{Clock: clk},
		Blobs:  bs,
		Codec:  newRealCodec(),
		spokes: spokeRegistry{work: map[string]*spokeWorkEntry{}},
	}
	entry := &spokeWorkEntry{
		id:             run.ID,
		snapshotID:     "s-new",
		objectKey:      "k-new.acbk",
		manifestKey:    "k-new.manifest.json",
		policy:         pol,
		target:         tg,
		run:            run,
		nodeID:         "node-1",
		installationID: "inst-test",
	}
	m.spokes.putWork(entry.id, entry)

	if err := m.finalizeSpokeBackupSuccess(ctx, entry, "sha-new", "cipher-new", 128); err != nil {
		t.Fatalf("finalizeSpokeBackupSuccess: %v", err)
	}
	if !leaseHeldDuringDelete {
		t.Fatal("expected policy lease to be held during applyRetention store.Delete")
	}
	if repo.HasLease(t, pol.ID) {
		t.Fatal("expected policy lease to be released after applyRetention completes")
	}
}

func TestStartPolicyVerifyAsyncShutdownCancelsRunAndReleasesLease(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Unix(1766700000, 0)}
	repo := backupkit.NewSQLiteStore(t)
	tg := dbackup.Target{ID: "tg-1", Name: "t1", Enabled: true}
	pol := dbackup.Policy{ID: "p-1", Name: "pol", TargetID: "tg-1", Enabled: true}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	// Mark module as stopped so trackInflightStart returns false.
	m := &Module{
		Store: repo,
		Clock: clk,
		IDs:   ids.Random{Clock: clk},
		sched: schedulerState{stopped: true},
	}

	_, err := m.startPolicyVerifyAsync(ctx, pol, tg, nil)
	if err == nil {
		t.Fatal("expected error when starting verify during shutdown")
	}
	if repo.HasLease(t, pol.ID) {
		t.Fatal("expected lease released on shutdown race")
	}
	runs := repo.ListRuns(t, pol.ID)
	if len(runs) != 1 {
		t.Fatalf("expected 1 run record, got %d", len(runs))
	}
	for _, r := range runs {
		if r.State != dbackup.RunCancelled {
			t.Fatalf("run state = %s, want %s (must not leave dangling running row)", r.State, dbackup.RunCancelled)
		}
		if r.FinishedAt == nil {
			t.Fatal("expected FinishedAt set on cancelled run")
		}
	}
	_ = io.EOF
}
