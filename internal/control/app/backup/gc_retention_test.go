package backup

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dnotify "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// P1 #5: applyRetention logs structured retention_blocked when BlobStore returns ErrBlobLocked.
func TestApplyRetentionLogsRetentionBlockedOnErrBlobLocked(t *testing.T) {
	t.Parallel()
	repo := backupkit.NewSQLiteStore(t)
	blob := newMemBlobStore()
	blob.deleteErr = port.ErrBlobLocked
	clk := hostfake.NewClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	var logBuf bytes.Buffer
	mod := &Module{
		Store:  repo,
		Clock:  clk,
		IDs:    ids.Random{Clock: clk},
		Codec:  fakeCodec{},
		Logger: slog.New(slog.NewJSONHandler(&logBuf, nil)),
	}

	tg := dbackup.Target{ID: "tg-1", Name: "tg-1", Enabled: true}
	pol := dbackup.Policy{
		ID: "pol-1", Name: "hub-self", TargetID: tg.ID, Timezone: "UTC",
		RetentionJSON: `{"keep_last":1,"hourly":0,"daily":0,"weekly":0,"monthly":0,"yearly":0,"max_age_days":0,"min_keep":1}`,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)
	repo.MustInsertSnapshot(t, dbackup.Snapshot{ID: "s-new", PolicyID: pol.ID, TargetID: tg.ID, ObjectKey: "k-new", CreatedAt: clk.Now().Add(-1 * time.Hour).Unix()})
	repo.MustInsertSnapshot(t, dbackup.Snapshot{ID: "s-old", PolicyID: pol.ID, TargetID: tg.ID, ObjectKey: "k-old", CreatedAt: clk.Now().Add(-48 * time.Hour).Unix()})

	mod.applyRetention(context.Background(), pol, tg, blob, "hub", "inst-1")

	if !strings.Contains(logBuf.String(), `"event":"retention_blocked"`) {
		t.Fatalf("expected structured retention_blocked log, got: %s", logBuf.String())
	}
	if repo.MustGetSnapshot(t, "s-old").DeletedAt != nil {
		t.Fatal("locked snapshot must not be marked deleted in DB")
	}
}

func TestGCPrunedTombstonesBrokenChainAbortsAndSecondGCNoDuplicateDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Unix(1766700000, 0))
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
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	clk := hostfake.NewClock(now)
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

func TestApplyRetentionRunsInsidePolicyLease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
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
		spokes: spokeRegistry{work: map[string]spokeWork{}},
	}
	entry := &workEntry[backupWork]{
		id:     run.ID,
		nodeID: "node-1",
		payload: backupWork{
			snapshotID:     "s-new",
			objectKey:      "k-new.acbk",
			manifestKey:    "k-new.manifest.json",
			policy:         pol,
			target:         tg,
			run:            run,
			installationID: "inst-test",
		},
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

// P1-2: Hub GC must skip filesystem+direct targets entirely.
func TestRunGCSkipsSpokeLocalFilesystemDirectTarget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	repo := backupkit.NewSQLiteStore(t)
	tg, pol, part, obj := spokeLocalFixture(t, repo, clk)
	fac := &fsDirFactory{}
	aud := &recordingAuditor{}
	notif := &recordingNotifier{}
	m := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, Blobs: fac, Codec: newRealCodec(), Audit: aud, Notifier: notif}

	m.runGC(ctx)

	if n := fac.openCount(tg.ID); n != 0 {
		t.Fatalf("Hub GC opened Spoke-local target %d times, want 0", n)
	}
	assertFilesExist(t, part, obj, filepath.Join(filepath.Dir(filepath.Dir(obj)), "tombstones", "s-dead.json"))
	if repo.MustGetSnapshot(t, "s-dead").TombstoneKey == nil {
		t.Fatal("tombstone key of Spoke-local snapshot must not be cleared by Hub GC")
	}
	for _, r := range aud.snapshot() {
		if strings.HasPrefix(r.Op, "backup.gc") {
			t.Fatalf("unexpected GC audit for Spoke-local target: %+v", r)
		}
	}
	for _, s := range notif.snapshot() {
		if strings.Contains(s.DedupeKey, tg.ID) {
			t.Fatalf("unexpected alert for Spoke-local target: %+v", s)
		}
	}
	_ = pol
}

func TestRetentionLockedEmitsAlertAuditAndContinues(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Unix(1766600000, 0))
	repo := backupkit.NewSQLiteStore(t)
	bs := newRichBlobStore()
	notif := &recordingNotifier{}
	aud := &recordingAuditor{}

	tg := dbackup.Target{
		ID: "tg-1", Name: "s3-lock", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	pol := dbackup.Policy{
		ID: "p-1", Name: "ret-pol", SourceKind: dbackup.SourceHubControl, TargetID: "tg-1",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, RestoreDrillDays: 0, FailureAlertThreshold: 1, Enabled: true,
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
	_ = putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s3", s2.ManifestSHA256, 1766500300)
	bs.lockedKeys[s1.ObjectKey] = true

	m.applyRetention(ctx, pol, tg, bs, "", "inst-test")

	if repo.MustGetSnapshot(t, s1.ID).DeletedAt != nil {
		t.Fatal("locked snapshot s1 must remain alive in DB")
	}
	if _, found, _ := bs.Head(ctx, s1.ManifestKey); !found {
		t.Fatal("locked snapshot s1 manifest must NOT be deleted")
	}
	gotS2 := repo.MustGetSnapshot(t, s2.ID)
	if gotS2.DeletedAt == nil || gotS2.TombstoneKey == nil {
		t.Fatal("unlocked snapshot s2 must be marked deleted with tombstone")
	}
	if _, found, _ := bs.Head(ctx, *gotS2.TombstoneKey); !found {
		t.Fatal("tombstone for s2 must exist in blobstore")
	}
	if m.retentionBlockedTotal.Load() != 1 {
		t.Fatalf("retentionBlockedTotal = %d, want 1", m.retentionBlockedTotal.Load())
	}
	foundBlockedAlert := false
	for _, sig := range notif.snapshot() {
		if sig.Topic == api.TopicBackupRetentionBlocked && sig.State == dnotify.StateFiring {
			foundBlockedAlert = true
		}
	}
	if !foundBlockedAlert {
		t.Fatalf("expected firing %s alert", api.TopicBackupRetentionBlocked)
	}
	foundBlockedAudit := false
	for _, rec := range aud.snapshot() {
		if rec.Op == "backup.retention.blocked" && rec.Code == "retention_blocked" {
			foundBlockedAudit = true
		}
	}
	if !foundBlockedAudit {
		t.Fatalf("expected audit record for backup.retention.blocked, got %+v", aud.snapshot())
	}
}

func TestGCAbortsExpiredUploadsSkipsFreshAndCleansOldTombstones(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Unix(1766600000, 0)
	clk := hostfake.NewClock(now)
	repo := backupkit.NewSQLiteStore(t)
	bs := newRichBlobStore()
	aud := &recordingAuditor{}
	tmpDir := t.TempDir()

	staleDir := filepath.Join(tmpDir, "hub-backup-stale")
	freshDir := filepath.Join(tmpDir, "hub-backup-fresh")
	_ = os.MkdirAll(staleDir, 0o700)
	_ = os.MkdirAll(freshDir, 0o700)
	oldTime := now.Add(-2 * time.Hour)
	_ = os.Chtimes(staleDir, oldTime, oldTime)
	_ = os.Chtimes(freshDir, now.Add(-5*time.Minute), now.Add(-5*time.Minute))

	tg := dbackup.Target{
		ID: "tg-1", Name: "s3", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	pol := dbackup.Policy{
		ID: "p-1", Name: "pol", SourceKind: dbackup.SourceHubControl, TargetID: "tg-1",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, RestoreDrillDays: 0, FailureAlertThreshold: 1, Enabled: true,
	}
	repo.MustInsertPolicy(t, pol)

	instID := repo.InstallationID(t)
	bs.incomplete = []port.IncompleteUpload{
		{Key: instID + "/p-1/snapshots/old.acbk", UploadID: "up-old", InitiatedAt: now.Add(-2 * time.Hour)},
		{Key: instID + "/p-1/snapshots/fresh.acbk", UploadID: "up-fresh", InitiatedAt: now.Add(-10 * time.Minute)},
	}

	s1 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s1", hashchain.Genesis, 1766500100)
	s2 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s2", s1.ManifestSHA256, 1766500200)
	m := &Module{
		Store: repo,
		Clock: clk,
		IDs:   ids.Random{Clock: clk},
		Blobs: bs,
		Codec: newRealCodec(),
		Hub:   fakeTempHub{dir: tmpDir},
		Audit: aud,
	}
	if err := m.deleteSnapshotAtomic(ctx, bs, s1, "", "inst-test", "retention"); err != nil {
		t.Fatalf("delete s1: %v", err)
	}
	p := repo.MustGetPolicy(t, "p-1")
	p.ChainHeadSHA256 = s2.ManifestSHA256
	p.ChainAnchorSHA256 = s1.ManifestSHA256
	repo.MustUpdatePolicy(t, p)

	tombKey := *repo.MustGetSnapshot(t, s1.ID).TombstoneKey
	m.runGC(ctx)

	if len(bs.aborted) != 1 || bs.aborted[0].UploadID != "up-old" {
		t.Fatalf("expected only up-old aborted, got %+v", bs.aborted)
	}
	if m.gcAbortedTotal.Load() != 1 {
		t.Fatalf("gcAbortedTotal = %d, want 1", m.gcAbortedTotal.Load())
	}
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("expected stale temp dir removed, err=%v", err)
	}
	if _, err := os.Stat(freshDir); err != nil {
		t.Fatalf("expected fresh temp dir preserved, err=%v", err)
	}
	if gotS1 := repo.MustGetSnapshot(t, s1.ID); gotS1.TombstoneKey != nil {
		t.Fatalf("expected tombstone_key cleared in DB after GC, got %v", *gotS1.TombstoneKey)
	}
	if _, found, _ := bs.Head(ctx, tombKey); found {
		t.Fatal("expected tombstone older than chain_anchor_sha256 to be cleaned by GC")
	}
}
