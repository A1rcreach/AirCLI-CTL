package backup

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dnotify "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func TestSnapshotDrillReportRejectsIllegalPredecessor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	repo := backupkit.NewSQLiteStore(t)
	repo.MustInsertTarget(t, dbackup.Target{ID: "tg-1", Name: "t1", Enabled: true})
	pol := dbackup.Policy{ID: "pol-1", Name: "p1", TargetID: "tg-1"}
	repo.MustInsertPolicy(t, pol)
	repo.MustInsertSnapshot(t, dbackup.Snapshot{ID: "s-unv", PolicyID: "pol-1", TargetID: "tg-1", VerifyState: dbackup.VerifyUnverified})
	repo.MustInsertSnapshot(t, dbackup.Snapshot{ID: "s-fail", PolicyID: "pol-1", TargetID: "tg-1", VerifyState: dbackup.VerifyFailed})
	repo.MustInsertSnapshot(t, dbackup.Snapshot{ID: "s-int", PolicyID: "pol-1", TargetID: "tg-1", VerifyState: dbackup.VerifyIntegrity})

	m := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}}

	for _, id := range []string{"s-unv", "s-fail"} {
		_, err := m.snapshots().drillReport(module.TypedCall[api.BackupSnapshotDrillReportParams]{Call: &module.Call{
			Ctx:    ctx,
			Caller: module.Caller{User: "admin"},
		}, Params: &api.BackupSnapshotDrillReportParams{ID: id, Passed: true}})
		if !errors.Is(err, fault.Conflict) {
			t.Fatalf("snapshotDrillReport(%s, passed=true) err = %v, want fault.Conflict", id, err)
		}
	}
	if got := repo.MustGetSnapshot(t, "s-unv"); got.VerifyState != dbackup.VerifyUnverified {
		t.Fatalf("s-unv mutated to %s", got.VerifyState)
	}
	if got := repo.MustGetSnapshot(t, "s-fail"); got.VerifyState != dbackup.VerifyFailed {
		t.Fatalf("s-fail mutated to %s", got.VerifyState)
	}

	// Legal transition: verified_integrity -> verified_restore succeeds.
	if _, err := m.snapshots().drillReport(module.TypedCall[api.BackupSnapshotDrillReportParams]{Call: &module.Call{
		Ctx:    ctx,
		Caller: module.Caller{User: "admin"},
	},
		Params: &api.BackupSnapshotDrillReportParams{ID: "s-int", Passed: true},
	}); err != nil {
		t.Fatalf("snapshotDrillReport(s-int, passed=true) failed: %v", err)
	}
	if got := repo.MustGetSnapshot(t, "s-int"); got.VerifyState != dbackup.VerifyRestore {
		t.Fatalf("s-int state = %s, want verified_restore", got.VerifyState)
	}
}

func TestVerifyRejectsEmptyPrevManifest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Unix(1766700000, 0))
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
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Unix(1766700000, 0))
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

func TestVerifyManifestChainTombstonesAndChainAnchor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Unix(1766600000, 0))
	repo := backupkit.NewSQLiteStore(t)
	bs := newRichBlobStore()
	notif := &recordingNotifier{}
	aud := &recordingAuditor{}

	tg := dbackup.Target{
		ID: "tg-1", Name: "local", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	repo.MustInsertTarget(t, tg)

	verifyExpr := "0 3 * * *"
	pol := dbackup.Policy{
		ID: "p-1", Name: "hub-daily", SourceKind: dbackup.SourceHubControl, TargetID: "tg-1",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":2,"min_keep":1}`, VerifyScheduleExpr: &verifyExpr,
		RestoreDrillDays: 30, FailureAlertThreshold: 2, Enabled: true,
	}
	repo.MustInsertPolicy(t, pol)

	m := &Module{
		Store:    repo,
		Clock:    clk,
		IDs:      ids.Random{Clock: clk},
		Blobs:    bs,
		Codec:    newRealCodec(),
		Notifier: notif,
		Audit:    aud,
	}

	s1 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s1", hashchain.Genesis, 1766500100)
	s2 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s2", s1.ManifestSHA256, 1766500200)
	s3 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s3", s2.ManifestSHA256, 1766500300)
	p := repo.MustGetPolicy(t, "p-1")
	p.ChainHeadSHA256 = s3.ManifestSHA256
	repo.MustUpdatePolicy(t, p)

	if err := m.deleteSnapshotAtomic(ctx, bs, s1, "", "inst-test", "retention"); err != nil {
		t.Fatalf("deleteSnapshotAtomic(s1): %v", err)
	}

	got, err := m.verifySnapshotIntegrity(ctx, s3.ID)
	if err != nil {
		t.Fatalf("verifySnapshotIntegrity(s3) failed: %v", err)
	}
	if got.VerifyState != dbackup.VerifyIntegrity {
		t.Fatalf("verify state = %s, want verified_integrity", got.VerifyState)
	}
	if got := repo.MustGetPolicy(t, "p-1").ChainAnchorSHA256; got != s1.ManifestSHA256 {
		t.Fatalf("chain_anchor_sha256 = %q, want %q", got, s1.ManifestSHA256)
	}

	// Tamper predecessor manifest -> verify_failed + alert + audit.
	bs.mu.Lock()
	bs.objects[s2.ManifestKey] = []byte("corrupted")
	bs.mu.Unlock()

	got2, err := m.verifySnapshotIntegrity(ctx, s3.ID)
	if err == nil {
		t.Fatal("expected verifySnapshotIntegrity to fail on tampered predecessor manifest")
	}
	if got2.VerifyState != dbackup.VerifyFailed {
		t.Fatalf("verify state after tamper = %s, want verify_failed", got2.VerifyState)
	}
	foundVerifyAlert := false
	for _, sig := range notif.snapshot() {
		if sig.Topic == api.TopicBackupVerifyFailed && sig.State == dnotify.StateFiring {
			foundVerifyAlert = true
		}
	}
	if !foundVerifyAlert {
		t.Fatalf("expected firing %s alert, got %+v", api.TopicBackupVerifyFailed, notif.snapshot())
	}
	if len(aud.snapshot()) < 2 {
		t.Fatalf("expected audit records for verify pass & fail, got %d", len(aud.snapshot()))
	}
}

func TestScheduledVerifyTriggerAndCompletion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Unix(1766600000, 0)
	clk := hostfake.NewClock(now)
	repo := backupkit.NewSQLiteStore(t)
	bs := newRichBlobStore()
	notif := &recordingNotifier{}
	aud := &recordingAuditor{}

	tg := dbackup.Target{
		ID: "tg-1", Name: "local", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	repo.MustInsertTarget(t, tg)

	futureRun := now.Add(2 * time.Hour).Unix()
	dueVerify := now.Add(-10 * time.Second).Unix()
	verifyExpr := "0 * * * *"
	pol := dbackup.Policy{
		ID: "p-v", Name: "sched-verify", SourceKind: dbackup.SourceHubControl, TargetID: "tg-1",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":2,"min_keep":1}`, VerifyScheduleExpr: &verifyExpr,
		RestoreDrillDays: 30, FailureAlertThreshold: 2, Enabled: true,
		NextRunAt: &futureRun, NextVerifyAt: &dueVerify,
	}
	repo.MustInsertPolicy(t, pol)

	s1 := putTestSnapshot(t, bs, repo, "p-v", "tg-1", "s1", hashchain.Genesis, 1766500100)
	p := repo.MustGetPolicy(t, "p-v")
	p.ChainHeadSHA256 = s1.ManifestSHA256
	repo.MustUpdatePolicy(t, p)

	m := &Module{
		Store:    repo,
		Clock:    clk,
		IDs:      ids.Random{Clock: clk},
		Blobs:    bs,
		Codec:    newRealCodec(),
		Notifier: notif,
		Audit:    aud,
	}

	if _, err := m.tickScheduled(ctx); err != nil {
		t.Fatalf("tickScheduled: %v", err)
	}
	m.sched.inflightWG.Wait()

	gotS1 := repo.MustGetSnapshot(t, s1.ID)
	if gotS1.VerifyState != dbackup.VerifyIntegrity {
		t.Fatalf("scheduled verify state = %s, want verified_integrity", gotS1.VerifyState)
	}
	gotPV := repo.MustGetPolicy(t, "p-v")
	if gotPV.NextVerifyAt == nil || *gotPV.NextVerifyAt <= now.Unix() {
		t.Fatalf("expected NextVerifyAt advanced to future, got %v", gotPV.NextVerifyAt)
	}
	foundVerifyRun := false
	runs := repo.ListRuns(t, "p-v")
	for _, r := range runs {
		if r.TriggerKind == dbackup.TriggerVerify && r.State == dbackup.RunSucceeded {
			foundVerifyRun = true
		}
	}
	if !foundVerifyRun {
		t.Fatalf("expected succeeded TriggerVerify run, got %+v", runs)
	}
}
