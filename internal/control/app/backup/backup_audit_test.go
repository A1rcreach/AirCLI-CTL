package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"iter"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type fakeSealer struct{}

func (fakeSealer) KeyID() string { return "mk-test" }
func (fakeSealer) Seal(_ port.Binding, plain []byte) ([]byte, error) {
	return append([]byte("sealed:"), plain...), nil
}
func (fakeSealer) Open(_ port.Binding, sealed []byte) ([]byte, error) {
	return bytes.TrimPrefix(sealed, []byte("sealed:")), nil
}

type fakeRecCodec struct{}

func (fakeRecCodec) Generate() ([]byte, []byte, string, error) {
	seed := bytes.Repeat([]byte{0x11}, 32)
	pub := bytes.Repeat([]byte{0x22}, 32)
	return seed, pub, fingerprintPub(pub), nil
}
func (fakeRecCodec) EncodeBech32(_ []byte) (string, error)      { return "airk1test", nil }
func (fakeRecCodec) EncodeMnemonic(_ []byte) (string, error)    { return "abandon abandon", nil }
func (fakeRecCodec) WrapPassphrase(_, _ []byte) (string, error) { return "airkp1test", nil }

// failInsertSnapStore wraps real SQLiteStore and fails only InsertBackupSnapshot
// so commit-rollback tests verify real SQLite transaction atomicity.
type failInsertSnapStore struct {
	*backupkit.SQLiteStore
}

func (f *failInsertSnapStore) Write(ctx context.Context, fn func(port.BackupRepo) error) error {
	return f.SQLiteStore.Write(ctx, func(r port.BackupRepo) error {
		return fn(failInsertSnapRepo{BackupRepo: r})
	})
}

type failInsertSnapRepo struct{ port.BackupRepo }

func (failInsertSnapRepo) InsertBackupSnapshot(dbackup.Snapshot) error {
	return errors.New("simulated sqlite insert failure")
}

type memBlobStore struct {
	mu        sync.Mutex
	objs      map[string][]byte
	deleted   []string
	deleteErr error
}

func newMemBlobStore() *memBlobStore {
	return &memBlobStore{objs: map[string][]byte{}}
}

func (s *memBlobStore) PutStream(_ context.Context, key string, r io.Reader, _ port.PutOptions) (port.ObjectMeta, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return port.ObjectMeta{}, err
	}
	s.mu.Lock()
	s.objs[key] = b
	s.mu.Unlock()
	return port.ObjectMeta{Key: key, Size: int64(len(b))}, nil
}
func (s *memBlobStore) GetStream(_ context.Context, key string) (io.ReadCloser, port.ObjectMeta, error) {
	s.mu.Lock()
	b := s.objs[key]
	s.mu.Unlock()
	return io.NopCloser(bytes.NewReader(b)), port.ObjectMeta{Key: key, Size: int64(len(b))}, nil
}
func (s *memBlobStore) Head(_ context.Context, key string) (port.ObjectMeta, bool, error) {
	s.mu.Lock()
	b, ok := s.objs[key]
	s.mu.Unlock()
	return port.ObjectMeta{Key: key, Size: int64(len(b))}, ok, nil
}
func (s *memBlobStore) List(_ context.Context, _ string) iter.Seq2[port.ObjectMeta, error] {
	return func(_ func(port.ObjectMeta, error) bool) {}
}
func (s *memBlobStore) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deleteErr != nil {
		return s.deleteErr
	}
	delete(s.objs, key)
	s.deleted = append(s.deleted, key)
	return nil
}
func (s *memBlobStore) ListIncompleteUploads(_ context.Context, _ string) ([]port.IncompleteUpload, error) {
	return nil, nil
}
func (s *memBlobStore) AbortUpload(_ context.Context, _ port.IncompleteUpload) error { return nil }
func (s *memBlobStore) Probe(_ context.Context) (port.ProbeReport, error) {
	return port.ProbeReport{Reachable: true, ConditionalCreateSupported: true}, nil
}

type fakeBlobFactory struct{ store port.BlobStore }

func (f fakeBlobFactory) Open(_ context.Context, _ dbackup.Target, _ []byte) (port.BlobStore, error) {
	return f.store, nil
}

type fakeCodec struct{}

func (fakeCodec) EncodeHubStream(w io.Writer, r io.Reader, _ port.HubEncodeParams) (port.HubEncodeResult, error) {
	_, _ = io.Copy(io.Discard, r)
	payload := []byte("ciphertext-bytes-1234567890")
	_, err := w.Write(payload)
	return port.HubEncodeResult{
		HeaderSHA256:     strings.Repeat("a", 64),
		PayloadSHA256:    strings.Repeat("b", 64),
		CiphertextSHA256: strings.Repeat("c", 64),
		CiphertextBytes:  int64(len(payload)),
	}, err
}
func (fakeCodec) EncodeServiceStream(w io.Writer, r io.Reader, _ port.ServiceEncodeParams) (port.HubEncodeResult, error) {
	b, _ := io.ReadAll(r)
	_, _ = w.Write(b)
	return port.HubEncodeResult{HeaderSHA256: "h", PayloadSHA256: "p", CiphertextSHA256: "c", CiphertextBytes: int64(len(b))}, nil
}
func (c fakeCodec) DecodeServiceToTempFile(r io.Reader, targetKey []byte, tempDir string) (string, error) {
	if err := os.MkdirAll(tempDir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(tempDir, "acbk-plain-*.tar")
	if err != nil {
		return "", err
	}
	path := tmp.Name()
	_, derr := c.DecodeServiceStream(r, tmp, targetKey)
	_ = tmp.Close()
	if derr != nil {
		_ = os.Remove(path)
		return "", derr
	}
	return path, nil
}

func (fakeCodec) DecodeServiceStream(r io.Reader, w io.Writer, _ []byte) (port.ServiceDecodeResult, error) {
	_, _ = io.Copy(w, r)
	return port.ServiceDecodeResult{HeaderSHA256: "h", PayloadSHA256: "p"}, nil
}
func (fakeCodec) VerifyCiphertextStream(_ io.Reader) (port.ACBKHeader, string, string, int64, error) {
	return port.ACBKHeader{}, "", "", 0, nil
}
func (fakeCodec) MarshalManifest(m port.ACBKManifest) ([]byte, string, error) {
	b, err := json.Marshal(m)
	return b, strings.Repeat("d", 64), err
}
func (fakeCodec) UnmarshalManifest(raw []byte) (port.ACBKManifest, error) {
	var m port.ACBKManifest
	return m, json.Unmarshal(raw, &m)
}
func (fakeCodec) MarshalTombstone(t port.ACBKTombstone) ([]byte, error) { return json.Marshal(t) }
func (fakeCodec) UnmarshalTombstone(raw []byte) (port.ACBKTombstone, error) {
	var t port.ACBKTombstone
	return t, json.Unmarshal(raw, &t)
}

type fakeHub struct{ tmpDir string }

func (h fakeHub) TempDir() string                        { return h.tmpDir }
func (h fakeHub) ServiceConfigPath() string              { return "" }
func (h fakeHub) DBSizeBytes() (int64, error)            { return 1024, nil }
func (h fakeHub) AvailableBytes(_ string) (int64, error) { return 1 << 20, nil }
func (h fakeHub) Snapshot(_ context.Context, dstPath string) error {
	return os.WriteFile(dstPath, []byte("fake-sqlite"), 0o600)
}
func (h fakeHub) VerifySnapshotDB(_ context.Context, _ string) (port.HubDBInfo, error) {
	return port.HubDBInfo{
		InstallationID: "inst-test",
		SchemaIdentity: "schema-1",
		MasterKeyID:    "mk-test",
		AuditAnchor:    port.AuditAnchor{Seq: 1, Hash: "h1"},
	}, nil
}

type fakeMKReader struct{}

func (fakeMKReader) ReadForBackup(_ string) ([]byte, error) {
	return bytes.Repeat([]byte{0x33}, 32), nil
}

// P1 #2: Fast restart (< 120s) unconditionally reaps active leases, and tickScheduled reaps expired leases.
func TestFastRestartReapsActiveLeaseAndTickReapsExpiredLease(t *testing.T) {
	repo := backupkit.NewSQLiteStore(t)
	clk := &fakeClock{now: time.Unix(1000, 0)}
	pid := "pol-1"
	repo.MustInsertTarget(t, dbackup.Target{ID: "tg-1", Name: "t1", Enabled: true})
	repo.MustInsertPolicy(t, dbackup.Policy{ID: pid, Name: "p1", TargetID: "tg-1", Enabled: false})
	repo.MustInsertRun(t, dbackup.Run{ID: "run-active", PolicyID: &pid, PolicyName: "p1", State: dbackup.RunRunning, LeaseToken: "tok1"})
	repo.MustAcquireLease(t, dbackup.Lease{PolicyID: pid, RunID: "run-active", LeaseToken: "tok1", LeasedUntil: 1120}) // still future!

	mod := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}}
	if err := mod.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer mod.Stop()

	if got := repo.MustGetRun(t, "run-active"); got.State != dbackup.RunInterrupted {
		t.Fatalf("expected active run reaped on fast restart, got %s", got.State)
	}
	if repo.HasLease(t, pid) {
		t.Fatal("expected all leases cleared on fast restart")
	}

	// Now insert a run with an expired lease and verify tickScheduled reaps it.
	repo.MustInsertRun(t, dbackup.Run{ID: "run-expired", PolicyID: &pid, PolicyName: "p1", State: dbackup.RunRunning, LeaseToken: "tok2"})
	repo.MustAcquireLease(t, dbackup.Lease{PolicyID: pid, RunID: "run-expired", LeaseToken: "tok2", LeasedUntil: 999})
	if _, err := mod.tickScheduled(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := repo.MustGetRun(t, "run-expired"); got.State != dbackup.RunInterrupted || repo.HasLease(t, pid) {
		t.Fatalf("expected expired lease reaped in tickScheduled: run=%+v hasLease=%v", got, repo.HasLease(t, pid))
	}
}

// P1 #3: Concurrent Stop() vs trackInflightStart never panics, and rapid enable/disable leaves no dead scheduler.
func TestSchedulerLoopExitNoTOCTOUAndStopInflightNoRace(t *testing.T) {
	repo := backupkit.NewSQLiteStore(t)
	clk := clock.System{}
	mod := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}}
	if err := mod.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	repo.MustInsertTarget(t, dbackup.Target{ID: "t1", Name: "t1", Enabled: true})
	repo.MustInsertPolicy(t, dbackup.Policy{
		ID: "p1", Name: "p1", TargetID: "t1", Enabled: true, ScheduleExpr: "@daily", Timezone: "UTC",
	})

	for i := 0; i < 30; i++ {
		p := repo.MustGetPolicy(t, "p1")
		p.Enabled = true
		repo.MustUpdatePolicy(t, p)
		mod.reconcileActivation(context.Background())

		p = repo.MustGetPolicy(t, "p1")
		p.Enabled = false
		repo.MustUpdatePolicy(t, p)
		mod.reconcileActivation(context.Background())
	}
	// End with enabled=true and assert loop is alive.
	p := repo.MustGetPolicy(t, "p1")
	p.Enabled = true
	repo.MustUpdatePolicy(t, p)
	mod.reconcileActivation(context.Background())
	if !mod.GoroutineActive() {
		t.Fatal("scheduler loop died while enabledCount > 0 (TOCTOU)")
	}

	// Stress trackInflightStart concurrently with Stop().
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, cancel := context.WithCancel(context.Background())
			defer cancel()
			id := "r-" + string(rune('a'+n))
			if mod.trackInflightStart(id, cancel) {
				time.Sleep(time.Millisecond)
				mod.trackInflightEnd(id)
			}
		}(i)
	}
	mod.Stop()
	wg.Wait()

	// After Stop(), trackInflightStart must reject new runs.
	_, cancel := context.WithCancel(context.Background())
	defer cancel()
	if mod.trackInflightStart("after-stop", cancel) {
		t.Fatal("expected trackInflightStart to return false after Stop()")
	}
}

// P1 #4: DB commit failure rolls back uploaded .acbk and .manifest.json, marks commit_failed, releases lease.
func TestExecuteHubBackupRollsBackRemoteObjectsOnCommitFailure(t *testing.T) {
	repo := backupkit.NewSQLiteStore(t)
	failStore := &failInsertSnapStore{SQLiteStore: repo}
	repo.MustInsertRecoveryKey(t, dbackup.RecoveryKey{ID: "rk1", Fingerprint: strings.Repeat("f", 64), PubX25519: bytes.Repeat([]byte{0x22}, 32), Active: true})
	blob := newMemBlobStore()
	clk := clock.System{}
	mod := &Module{
		Store:      failStore,
		Sealer:     fakeSealer{},
		Clock:      clk,
		IDs:        ids.Random{Clock: clk},
		Blobs:      fakeBlobFactory{store: blob},
		Codec:      fakeCodec{},
		Hub:        fakeHub{tmpDir: t.TempDir()},
		MasterKeys: fakeMKReader{},
	}
	pid := "pol-1"
	tg := dbackup.Target{ID: "tg-1", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp","prefix":"hub"}`, Enabled: true}
	pol := dbackup.Policy{ID: pid, Name: "hub-self", TargetID: tg.ID, SourceKind: dbackup.SourceHubControl, Enabled: true}
	tg.Name = "tg-1"
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)
	run := dbackup.Run{ID: "run-1", PolicyID: &pid, PolicyName: pol.Name, State: dbackup.RunPending, LeaseToken: "lease-1"}
	repo.MustInsertRun(t, run)
	repo.MustAcquireLease(t, dbackup.Lease{PolicyID: pid, RunID: run.ID, LeaseToken: run.LeaseToken, LeasedUntil: clk.Now().Unix() + 120})

	mod.executeHubBackup(context.Background(), pol, tg, run)

	blob.mu.Lock()
	remaining := len(blob.objs)
	deleted := len(blob.deleted)
	blob.mu.Unlock()
	if remaining != 0 || deleted < 2 {
		t.Fatalf("expected both .acbk and .manifest.json rolled back: remaining=%d deleted=%d", remaining, deleted)
	}
	gotRun := repo.MustGetRun(t, run.ID)
	if gotRun.State != dbackup.RunFailed || gotRun.ErrorCode != "commit_failed" {
		t.Fatalf("expected run failed with commit_failed, got %+v", gotRun)
	}
	if repo.HasLease(t, pid) {
		t.Fatal("expected lease released on commit failure")
	}
}

// P1 #5: applyRetention logs structured retention_blocked when BlobStore returns ErrBlobLocked.
func TestApplyRetentionLogsRetentionBlockedOnErrBlobLocked(t *testing.T) {
	repo := backupkit.NewSQLiteStore(t)
	blob := newMemBlobStore()
	blob.deleteErr = port.ErrBlobLocked
	clk := &fakeClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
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

// P1 #10: pendingKeys TTL expiry (15m) and capacity cap (16).
func TestPendingRecoveryKeysTTLExpiryAndCapacityEviction(t *testing.T) {
	repo := backupkit.NewSQLiteStore(t)
	clk := &fakeClock{now: time.Unix(10000, 0)}
	mod := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, RecCodec: fakeRecCodec{}}

	callInit := func() api.BackupRecoveryKeyInitResult {
		res, err := mod.recoveryKeyInit(module.TypedCall[api.BackupRecoveryKeyInitParams]{
			Call: &module.Call{
				Ctx:    context.Background(),
				Caller: module.Caller{User: "admin"},
			},
			Params: &api.BackupRecoveryKeyInitParams{Format: "bech32"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return res.(api.BackupRecoveryKeyInitResult)
	}

	first := callInit()
	for i := 0; i < maxPendingKeys+4; i++ {
		clk.Advance(time.Second)
		callInit()
	}
	nPending, hasFirst := mod.pending.countAndHas(first.PendingID)
	if nPending > maxPendingKeys {
		t.Fatalf("pendingKeys exceeded cap: %d > %d", nPending, maxPendingKeys)
	}
	if hasFirst {
		t.Fatal("expected oldest pending key to be evicted")
	}

	// TTL expiry test.
	fresh := callInit()
	clk.Advance(pendingKeyTTL + time.Second)
	if _, err := mod.recoveryKeyConfirm(module.TypedCall[api.BackupRecoveryKeyConfirmParams]{Call: &module.Call{
		Ctx:    context.Background(),
		Caller: module.Caller{User: "admin"},
	},
		Params: &api.BackupRecoveryKeyConfirmParams{
			PendingID: fresh.PendingID,
			Code:      fresh.Fingerprint[len(fresh.Fingerprint)-8:],
		},
	}); err == nil {
		t.Fatal("expected expired pending recovery key to be rejected")
	}
}

// P2 #11 & #12: targetUpdate validates replaced secret & resets probe_state; policyUpdate resets chain_head_sha256 on TargetID switch.
func TestTargetUpdateAndPolicyUpdateInvariants(t *testing.T) {
	repo := backupkit.NewSQLiteStore(t)
	clk := &fakeClock{now: time.Unix(20000, 0)}
	mod := &Module{Store: repo, Sealer: fakeSealer{}, Clock: clk, IDs: ids.Random{Clock: clk}}

	probedAt := int64(19999)
	t1Cfg := `{"endpoint":"https://s3.example.com","bucket":"b1","region":"us-east-1","prefix":"","addressing":"path"}`
	repo.MustInsertTarget(t, dbackup.Target{
		ID: "t1", Name: "s3-1", Kind: dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","bucket":"b1","region":"us-east-1","prefix":"","addressing":"path"}`,
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
		ProbeState:        dbackup.ProbePassed,
		ProbeDetail:       "ok",
		ProbedAt:          &probedAt,
	})
	repo.MustInsertTarget(t, dbackup.Target{
		ID: "t2", Name: "fs-2", Kind: dbackup.TargetFilesystem,
		ConfigJSON:        `{"path":"/tmp/b2","prefix":""}`,
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
		ProbeState:        dbackup.ProbePassed,
	})

	// Invalid S3 secret on replace must be rejected.
	if _, err := mod.targetUpdate(module.TypedCall[api.BackupTargetUpdateParams]{Call: &module.Call{
		Ctx: context.Background(),
	},
		Params: &api.BackupTargetUpdateParams{
			ID: "t1", Name: "s3-1", Config: json.RawMessage(t1Cfg),
			SecretAction: "replace", Secret: json.RawMessage(`{"access_key_id":""}`),
			TransferMode: "hub_relay", NetworkScope: "public", ConditionalCreate: "required",
			RetentionLock: json.RawMessage(`{"mode":"none"}`), Enabled: true,
		},
	}); err == nil {
		t.Fatal("expected invalid S3 secret to be rejected on replace")
	}

	// Valid config/secret change must reset probe_state to unprobed.
	updRes, err := mod.targetUpdate(module.TypedCall[api.BackupTargetUpdateParams]{Call: &module.Call{
		Ctx: context.Background(),
	}, Params: &api.BackupTargetUpdateParams{
		ID: "t1", Name: "s3-1", Config: json.RawMessage(`{"endpoint":"https://s3.example.com","bucket":"b2","region":"us-east-1","prefix":"","addressing":"path"}`),
		SecretAction: "replace", Secret: json.RawMessage(`{"access_key_id":"AKIA2","secret_access_key":"SEC2"}`),
		TransferMode: "hub_relay", NetworkScope: "public", ConditionalCreate: "required",
		RetentionLock: json.RawMessage(`{"mode":"none"}`), Enabled: true,
	},
	})
	if err != nil {
		t.Fatal(err)
	}
	if updRes.(api.BackupTargetInfo).ProbeState != string(dbackup.ProbeUnprobed) {
		t.Fatalf("expected probe_state reset to unprobed, got %s", updRes.(api.BackupTargetInfo).ProbeState)
	}

	// P2 #12: policyUpdate switching TargetID resets ChainHeadSHA256.
	p1Ret := `{"keep_last":3,"hourly":0,"daily":0,"weekly":0,"monthly":0,"yearly":0,"max_age_days":0,"min_keep":1}`
	repo.MustInsertPolicy(t, dbackup.Policy{
		ID: "p1", Name: "hub-p", SourceKind: dbackup.SourceHubControl, SourceSpecJSON: `{}`,
		TargetID: "t1", ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON:    `{"keep_last":3,"hourly":0,"daily":0,"weekly":0,"monthly":0,"yearly":0,"max_age_days":0,"min_keep":1}`,
		RestoreDrillDays: 30, FailureAlertThreshold: 3, Enabled: false,
		ChainHeadSHA256: strings.Repeat("e", 64),
	})
	enFalse, drill, thresh := false, 30, 3
	if _, err := mod.policyUpdate(module.TypedCall[api.BackupPolicyUpdateParams]{Call: &module.Call{
		Ctx: context.Background(),
	}, Params: &api.BackupPolicyUpdateParams{
		ID: "p1", Name: "hub-p", SourceSpec: json.RawMessage(`{}`), TargetID: "t2",
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: "skip",
		Retention:        json.RawMessage(p1Ret),
		RestoreDrillDays: &drill, FailureAlertThreshold: &thresh, Enabled: &enFalse,
	},
	}); err != nil {
		t.Fatal(err)
	}
	if got := repo.MustGetPolicy(t, "p1").ChainHeadSHA256; got != "" {
		t.Fatalf("expected ChainHeadSHA256 reset on target switch, got %q", got)
	}
}
