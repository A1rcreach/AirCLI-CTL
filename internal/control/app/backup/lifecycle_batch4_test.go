package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	daudit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

type recordingNotifier struct {
	mu      sync.Mutex
	signals []dn.AlertSignal
}

func (n *recordingNotifier) Emit(_ context.Context, sig dn.AlertSignal) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.signals = append(n.signals, sig)
	return nil
}

func (n *recordingNotifier) snapshot() []dn.AlertSignal {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.signals)
}

type recordingAuditor struct {
	mu      sync.Mutex
	records []daudit.Record
}

func (a *recordingAuditor) Append(_ context.Context, r daudit.Record) (int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r.Seq = int64(len(a.records) + 1)
	a.records = append(a.records, r)
	return r.Seq, nil
}

func (a *recordingAuditor) snapshot() []daudit.Record {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.records)
}

type richBlobStore struct {
	mu          sync.Mutex
	objects     map[string][]byte
	lockedKeys  map[string]bool
	incomplete  []port.IncompleteUpload
	aborted     []port.IncompleteUpload
	deleteOrder []string
}

func newRichBlobStore() *richBlobStore {
	return &richBlobStore{
		objects:    map[string][]byte{},
		lockedKeys: map[string]bool{},
	}
}

func (s *richBlobStore) Open(_ context.Context, _ dbackup.Target, _ []byte) (port.BlobStore, error) {
	return s, nil
}

func (s *richBlobStore) PutStream(_ context.Context, key string, r io.Reader, _ port.PutOptions) (port.ObjectMeta, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return port.ObjectMeta{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects[key] = raw
	sum := sha256.Sum256(raw)
	return port.ObjectMeta{Key: key, Size: int64(len(raw)), SHA256: hex.EncodeToString(sum[:])}, nil
}

func (s *richBlobStore) GetStream(_ context.Context, key string) (io.ReadCloser, port.ObjectMeta, error) {
	s.mu.Lock()
	raw, ok := s.objects[key]
	s.mu.Unlock()
	if !ok {
		return nil, port.ObjectMeta{}, fmt.Errorf("%w: %s", port.ErrBlobPermanent, key)
	}
	sum := sha256.Sum256(raw)
	return io.NopCloser(bytes.NewReader(raw)), port.ObjectMeta{Key: key, Size: int64(len(raw)), SHA256: hex.EncodeToString(sum[:])}, nil
}

func (s *richBlobStore) Head(_ context.Context, key string) (port.ObjectMeta, bool, error) {
	s.mu.Lock()
	raw, ok := s.objects[key]
	s.mu.Unlock()
	if !ok {
		return port.ObjectMeta{}, false, nil
	}
	sum := sha256.Sum256(raw)
	return port.ObjectMeta{Key: key, Size: int64(len(raw)), SHA256: hex.EncodeToString(sum[:])}, true, nil
}

func (s *richBlobStore) List(_ context.Context, prefix string) iter.Seq2[port.ObjectMeta, error] {
	return func(yield func(port.ObjectMeta, error) bool) {
		s.mu.Lock()
		keys := make([]string, 0, len(s.objects))
		for k := range s.objects {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		}
		s.mu.Unlock()
		for _, k := range keys {
			if !yield(port.ObjectMeta{Key: k}, nil) {
				return
			}
		}
	}
}

func (s *richBlobStore) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockedKeys[key] {
		return fmt.Errorf("%w: compliance lock active on %s", port.ErrBlobLocked, key)
	}
	delete(s.objects, key)
	s.deleteOrder = append(s.deleteOrder, key)
	return nil
}

func (s *richBlobStore) ListIncompleteUploads(_ context.Context, prefix string) ([]port.IncompleteUpload, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []port.IncompleteUpload
	for _, u := range s.incomplete {
		if strings.HasPrefix(u.Key, prefix) {
			out = append(out, u)
		}
	}
	return out, nil
}

func (s *richBlobStore) AbortUpload(_ context.Context, u port.IncompleteUpload) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aborted = append(s.aborted, u)
	return nil
}

func (s *richBlobStore) Probe(_ context.Context) (port.ProbeReport, error) {
	return port.ProbeReport{Reachable: true}, nil
}

type chainCodec struct{ fakeCodec }

func (chainCodec) VerifyCiphertextStream(r io.Reader) (port.ACBKHeader, string, string, int64, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return port.ACBKHeader{}, "", "", 0, err
	}
	if len(raw) < 20 {
		return port.ACBKHeader{}, "", "", 0, fmt.Errorf("truncated ciphertext")
	}
	idx := bytes.IndexByte(raw, '\n')
	if idx <= 0 {
		return port.ACBKHeader{}, "", "", 0, fmt.Errorf("invalid header framing")
	}
	var hdr port.ACBKHeader
	if err := json.Unmarshal(raw[:idx], &hdr); err != nil {
		return port.ACBKHeader{}, "", "", 0, err
	}
	hsum := sha256.Sum256(raw[:idx])
	csum := sha256.Sum256(raw)
	return hdr, hex.EncodeToString(hsum[:]), hex.EncodeToString(csum[:]), int64(len(raw)), nil
}

func (chainCodec) MarshalManifest(m port.ACBKManifest) ([]byte, string, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

func (chainCodec) UnmarshalManifest(raw []byte) (port.ACBKManifest, error) {
	var m port.ACBKManifest
	return m, json.Unmarshal(raw, &m)
}

func (chainCodec) MarshalTombstone(t port.ACBKTombstone) ([]byte, error) { return json.Marshal(t) }
func (chainCodec) UnmarshalTombstone(raw []byte) (port.ACBKTombstone, error) {
	var t port.ACBKTombstone
	return t, json.Unmarshal(raw, &t)
}

func putTestSnapshot(t *testing.T, bs *richBlobStore, repo *fakeRepo, polID, tgID, snapID, prevSHA string, createdAt int64) dbackup.Snapshot {
	t.Helper()
	objKey, manKey, _ := dbackup.ObjectKeys("", "inst-test", polID, snapID, createdAt)
	hdrBytes, _ := json.Marshal(port.ACBKHeader{SnapshotID: snapID, PolicyID: polID, Format: "ACBK"})
	hsum := sha256.Sum256(hdrBytes)
	headerSHA := hex.EncodeToString(hsum[:])
	wire := append(append([]byte{}, hdrBytes...), '\n')
	wire = append(wire, []byte("encrypted-aead-frames-payload-"+snapID)...)
	csum := sha256.Sum256(wire)
	cipherSHA := hex.EncodeToString(csum[:])

	_, _ = bs.PutStream(context.Background(), objKey, bytes.NewReader(wire), port.PutOptions{})
	man := port.ACBKManifest{
		SnapshotID:         snapID,
		PolicyID:           polID,
		ObjectKey:          objKey,
		HeaderSHA256:       headerSHA,
		PayloadSHA256:      cipherSHA,
		CiphertextSHA256:   cipherSHA,
		CiphertextBytes:    int64(len(wire)),
		CreatedAt:          createdAt,
		PrevManifestSHA256: prevSHA,
	}
	manBytes, _ := json.Marshal(man)
	msum := sha256.Sum256(manBytes)
	manSHA := hex.EncodeToString(msum[:])
	_, _ = bs.PutStream(context.Background(), manKey, bytes.NewReader(manBytes), port.PutOptions{})

	snap := dbackup.Snapshot{
		ID:                 snapID,
		PolicyID:           polID,
		TargetID:           tgID,
		RunID:              "run-" + snapID,
		ObjectKey:          objKey,
		ManifestKey:        manKey,
		ManifestSHA256:     manSHA,
		PrevManifestSHA256: prevSHA,
		CiphertextSHA256:   cipherSHA,
		CiphertextBytes:    int64(len(wire)),
		EnvelopeKind:       dbackup.EnvelopeTargetKey,
		VerifyState:        dbackup.VerifyUnverified,
		CreatedAt:          createdAt,
	}
	_ = repo.InsertBackupSnapshot(snap)
	return snap
}

func TestBatch4VerifyManifestChainTombstonesAndChainAnchor(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Unix(1766600000, 0)}
	repo := newFakeRepo()
	bs := newRichBlobStore()
	notif := &recordingNotifier{}
	aud := &recordingAuditor{}

	tg := dbackup.Target{
		ID: "tg-1", Name: "local", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	_ = repo.InsertBackupTarget(tg)

	verifyExpr := "0 3 * * *"
	pol := dbackup.Policy{
		ID: "p-1", Name: "hub-daily", SourceKind: dbackup.SourceHubControl, TargetID: "tg-1",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":2,"min_keep":1}`, VerifyScheduleExpr: &verifyExpr,
		RestoreDrillDays: 30, FailureAlertThreshold: 2, Enabled: true,
	}
	_ = repo.InsertBackupPolicy(pol)

	m := &Module{
		Store:    repo,
		Clock:    clk,
		IDs:      ids.Random{Clock: clk},
		Blobs:    bs,
		Codec:    chainCodec{},
		Notifier: notif,
		Audit:    aud,
	}

	s1 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s1", hashchain.Genesis, 1766500100)
	s2 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s2", s1.ManifestSHA256, 1766500200)
	s3 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s3", s2.ManifestSHA256, 1766500300)
	p := repo.policies["p-1"]
	p.ChainHeadSHA256 = s3.ManifestSHA256
	repo.policies["p-1"] = p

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
	if repo.policies["p-1"].ChainAnchorSHA256 != s1.ManifestSHA256 {
		t.Fatalf("chain_anchor_sha256 = %q, want %q", repo.policies["p-1"].ChainAnchorSHA256, s1.ManifestSHA256)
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
		if sig.Topic == api.TopicBackupVerifyFailed && sig.State == dn.StateFiring {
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

func TestBatch4RetentionLockedEmitsAlertAuditAndContinues(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Unix(1766600000, 0)}
	repo := newFakeRepo()
	bs := newRichBlobStore()
	notif := &recordingNotifier{}
	aud := &recordingAuditor{}

	tg := dbackup.Target{
		ID: "tg-1", Name: "s3-lock", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	_ = repo.InsertBackupTarget(tg)
	pol := dbackup.Policy{
		ID: "p-1", Name: "ret-pol", SourceKind: dbackup.SourceHubControl, TargetID: "tg-1",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, RestoreDrillDays: 0, FailureAlertThreshold: 1, Enabled: true,
	}
	_ = repo.InsertBackupPolicy(pol)

	m := &Module{
		Store:    repo,
		Clock:    clk,
		IDs:      ids.Random{Clock: clk},
		Blobs:    bs,
		Codec:    chainCodec{},
		Notifier: notif,
		Audit:    aud,
	}

	s1 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s1", hashchain.Genesis, 1766500100)
	s2 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s2", s1.ManifestSHA256, 1766500200)
	_ = putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s3", s2.ManifestSHA256, 1766500300)
	bs.lockedKeys[s1.ObjectKey] = true

	m.applyRetention(ctx, pol, tg, bs, "", "inst-test")

	if repo.snapshots[s1.ID].DeletedAt != nil {
		t.Fatal("locked snapshot s1 must remain alive in DB")
	}
	if _, found, _ := bs.Head(ctx, s1.ManifestKey); !found {
		t.Fatal("locked snapshot s1 manifest must NOT be deleted")
	}
	if repo.snapshots[s2.ID].DeletedAt == nil || repo.snapshots[s2.ID].TombstoneKey == nil {
		t.Fatal("unlocked snapshot s2 must be marked deleted with tombstone")
	}
	if _, found, _ := bs.Head(ctx, *repo.snapshots[s2.ID].TombstoneKey); !found {
		t.Fatal("tombstone for s2 must exist in blobstore")
	}
	if m.retentionBlockedTotal.Load() != 1 {
		t.Fatalf("retentionBlockedTotal = %d, want 1", m.retentionBlockedTotal.Load())
	}
	foundBlockedAlert := false
	for _, sig := range notif.snapshot() {
		if sig.Topic == api.TopicBackupRetentionBlocked && sig.State == dn.StateFiring {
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

type fakeTempHub struct {
	port.HubSnapshotter
	dir string
}

func (f fakeTempHub) TempDir() string { return f.dir }

func TestBatch4GCAbortsExpiredUploadsSkipsFreshAndCleansOldTombstones(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1766600000, 0)
	clk := &fakeClock{now: now}
	repo := newFakeRepo()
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
	_ = repo.InsertBackupTarget(tg)
	pol := dbackup.Policy{
		ID: "p-1", Name: "pol", SourceKind: dbackup.SourceHubControl, TargetID: "tg-1",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, RestoreDrillDays: 0, FailureAlertThreshold: 1, Enabled: true,
	}
	_ = repo.InsertBackupPolicy(pol)

	bs.incomplete = []port.IncompleteUpload{
		{Key: "inst-test/p-1/snapshots/old.acbk", UploadID: "up-old", InitiatedAt: now.Add(-2 * time.Hour)},
		{Key: "inst-test/p-1/snapshots/fresh.acbk", UploadID: "up-fresh", InitiatedAt: now.Add(-10 * time.Minute)},
	}

	s1 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s1", hashchain.Genesis, 1766500100)
	s2 := putTestSnapshot(t, bs, repo, "p-1", "tg-1", "s2", s1.ManifestSHA256, 1766500200)
	m := &Module{
		Store: repo,
		Clock: clk,
		IDs:   ids.Random{Clock: clk},
		Blobs: bs,
		Codec: chainCodec{},
		Hub:   fakeTempHub{dir: tmpDir},
		Audit: aud,
	}
	if err := m.deleteSnapshotAtomic(ctx, bs, s1, "", "inst-test", "retention"); err != nil {
		t.Fatalf("delete s1: %v", err)
	}
	p := repo.policies["p-1"]
	p.ChainHeadSHA256 = s2.ManifestSHA256
	p.ChainAnchorSHA256 = s1.ManifestSHA256
	repo.policies["p-1"] = p

	tombKey := *repo.snapshots[s1.ID].TombstoneKey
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
	if repo.snapshots[s1.ID].TombstoneKey != nil {
		t.Fatalf("expected tombstone_key cleared in DB after GC, got %v", *repo.snapshots[s1.ID].TombstoneKey)
	}
	if _, found, _ := bs.Head(ctx, tombKey); found {
		t.Fatal("expected tombstone older than chain_anchor_sha256 to be cleaned by GC")
	}
}

func TestBatch4DormantZeroNoiseAndDisableResolvesAlerts(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Unix(1766600000, 0)}
	repo := newFakeRepo()
	notif := &recordingNotifier{}
	m := &Module{
		Store:    repo,
		Clock:    clk,
		IDs:      ids.Random{Clock: clk},
		Notifier: notif,
	}

	if err := m.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer m.Stop()
	if m.GoroutineActive() {
		t.Fatal("expected 0 goroutines when Dormant")
	}
	if ms := m.BackupMetrics(ctx); ms.Active {
		t.Fatalf("expected dormant BackupMetrics.Active=false, got %+v", ms)
	}

	disabledPol := dbackup.Policy{ID: "p-off", Name: "off", TargetID: "tg-1", Enabled: false, FailureAlertThreshold: 1}
	disabledTg := dbackup.Target{ID: "tg-1", Name: "t1", Enabled: false}
	m.emitRunFailed(ctx, disabledPol, disabledTg, 3, "target_unavailable", "down")
	if len(notif.snapshot()) != 0 {
		t.Fatalf("expected 0 alerts emitted while disabled/dormant, got %+v", notif.snapshot())
	}

	_ = repo.InsertBackupTarget(dbackup.Target{
		ID: "tg-on", Name: "t-on", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	})
	_ = repo.InsertBackupPolicy(dbackup.Policy{
		ID: "p-on", Name: "on", SourceKind: dbackup.SourceHubControl, TargetID: "tg-on",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, FailureAlertThreshold: 1, Enabled: true,
	})
	if _, err := m.setPolicyEnabled(ctx, "p-on", false); err != nil {
		t.Fatalf("setPolicyEnabled(false): %v", err)
	}
	resolvedTopics := map[string]bool{}
	for _, sig := range notif.snapshot() {
		if sig.State == dn.StateResolved {
			resolvedTopics[sig.DedupeKey] = true
		}
	}
	for _, want := range []string{
		backupRunFailedKey("p-on"),
		backupRunConsecutiveKey("p-on"),
		backupVerifyFailedKey("p-on"),
		backupMisfireSkippedKey("p-on"),
		backupRestoreDrillOverdueKey("p-on"),
		backupRetentionBlockedKey("p-on"),
	} {
		if !resolvedTopics[want] {
			t.Fatalf("expected resolve signal for %q on policy disable", want)
		}
	}
	_ = module.Call{}
}

func TestBatch4ScheduledVerifyTriggerAndCompletion(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1766600000, 0)
	clk := &fakeClock{now: now}
	repo := newFakeRepo()
	bs := newRichBlobStore()
	notif := &recordingNotifier{}
	aud := &recordingAuditor{}

	tg := dbackup.Target{
		ID: "tg-1", Name: "local", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	_ = repo.InsertBackupTarget(tg)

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
	_ = repo.InsertBackupPolicy(pol)

	s1 := putTestSnapshot(t, bs, repo, "p-v", "tg-1", "s1", hashchain.Genesis, 1766500100)
	p := repo.policies["p-v"]
	p.ChainHeadSHA256 = s1.ManifestSHA256
	repo.policies["p-v"] = p

	m := &Module{
		Store:    repo,
		Clock:    clk,
		IDs:      ids.Random{Clock: clk},
		Blobs:    bs,
		Codec:    chainCodec{},
		Notifier: notif,
		Audit:    aud,
	}

	if _, err := m.tickScheduled(ctx); err != nil {
		t.Fatalf("tickScheduled: %v", err)
	}
	m.sched.inflightWG.Wait()

	if repo.snapshots[s1.ID].VerifyState != dbackup.VerifyIntegrity {
		t.Fatalf("scheduled verify state = %s, want verified_integrity", repo.snapshots[s1.ID].VerifyState)
	}
	if repo.policies["p-v"].NextVerifyAt == nil || *repo.policies["p-v"].NextVerifyAt <= now.Unix() {
		t.Fatalf("expected NextVerifyAt advanced to future, got %v", repo.policies["p-v"].NextVerifyAt)
	}
	foundVerifyRun := false
	for _, r := range repo.runs {
		if r.TriggerKind == dbackup.TriggerVerify && r.State == dbackup.RunSucceeded {
			foundVerifyRun = true
		}
	}
	if !foundVerifyRun {
		t.Fatalf("expected succeeded TriggerVerify run, got %+v", repo.runs)
	}
}
