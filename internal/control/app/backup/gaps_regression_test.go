package backup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

type recordingOptsBlobStore struct {
	mu      sync.Mutex
	putOpts map[string]port.PutOptions
	data    map[string][]byte
	probeFn func(ctx context.Context) (port.ProbeReport, error)
}

func newRecordingOptsBlobStore() *recordingOptsBlobStore {
	return &recordingOptsBlobStore{
		putOpts: map[string]port.PutOptions{},
		data:    map[string][]byte{},
	}
}

func (s *recordingOptsBlobStore) Capabilities() port.BlobCapabilities {
	return port.BlobCapabilities{AtomicCreateOnly: true}
}

func (s *recordingOptsBlobStore) Probe(ctx context.Context) (port.ProbeReport, error) {
	if s.probeFn != nil {
		return s.probeFn(ctx)
	}
	return port.ProbeReport{Reachable: true}, nil
}

func (s *recordingOptsBlobStore) PutStream(_ context.Context, key string, r io.Reader, opts port.PutOptions) (port.ObjectMeta, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return port.ObjectMeta{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putOpts[key] = opts
	s.data[key] = b
	return port.ObjectMeta{Key: key, Size: int64(len(b))}, nil
}

func (s *recordingOptsBlobStore) Head(_ context.Context, key string) (port.ObjectMeta, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.data[key]
	if !ok {
		return port.ObjectMeta{}, false, nil
	}
	return port.ObjectMeta{Key: key, Size: int64(len(b))}, true, nil
}

func (s *recordingOptsBlobStore) GetStream(_ context.Context, key string) (io.ReadCloser, port.ObjectMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.data[key]
	if !ok {
		return nil, port.ObjectMeta{}, os.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(b)), port.ObjectMeta{Key: key, Size: int64(len(b))}, nil
}

func (s *recordingOptsBlobStore) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, key)
	return nil
}

func (s *recordingOptsBlobStore) List(_ context.Context, _ string) iter.Seq2[port.ObjectMeta, error] {
	return func(_ func(port.ObjectMeta, error) bool) {}
}

func (s *recordingOptsBlobStore) ListIncompleteUploads(_ context.Context, _ string) ([]port.IncompleteUpload, error) {
	return nil, nil
}

func (s *recordingOptsBlobStore) AbortUpload(_ context.Context, _ port.IncompleteUpload) error {
	return nil
}

type fixedBlobFactory struct{ store port.BlobStore }

func (f fixedBlobFactory) Open(_ context.Context, _ dbackup.Target, _ []byte) (port.BlobStore, error) {
	return f.store, nil
}

// Regression 1: Hub-local service_docker and host_paths policies must execute
// locally via startPolicyRunAsync (used by backup.run.start and the scheduler)
// instead of being misrouted to startSpokePolicyRunAsync.
func TestHubLocalNonControlPolicyRunsLocallyViaStartPolicyRunAsync(t *testing.T) {
	t.Parallel()
	mod, repo, blobs, relay := newSpokeMod(t)
	// Relay reports no remote spokes online; Hub-local execution must NOT depend on relay.
	relay.online = map[string]bool{}
	mod.HostStream = &recordingHostStream{}
	mod.Codec = newRealCodec()
	if err := mod.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer mod.Stop()

	sealer := mod.Sealer
	secSealed, err := sealer.Seal(port.Binding{Table: "backup_targets", Row: "tg-local", Purpose: "backup-target-secret"}, []byte(`{"access_key":"ak","secret_key":"sk"}`))
	if err != nil {
		t.Fatal(err)
	}
	keySealed, err := sealer.Seal(port.Binding{Table: "backup_targets", Row: "tg-local", Purpose: "backup-target-key"}, bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	tg := dbackup.Target{
		ID:                "tg-local",
		Name:              "s3-local-pol",
		Kind:              dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","bucket":"b","region":"us-east-1","addressing":"path"}`,
		SecretSealed:      secSealed,
		TargetKeySealed:   keySealed,
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	repo.MustInsertTarget(t, tg)

	futureNext := mod.Clock.Now().Unix() + 7200
	pol := dbackup.Policy{
		ID:                    "pol-hub-docker",
		Name:                  "hub-docker-svc",
		SourceKind:            dbackup.SourceServiceDocker,
		NodeID:                nil, // omitted => Hub-local
		SourceSpecJSON:        `{"service_name":"web"}`,
		TargetID:              tg.ID,
		ScheduleExpr:          "@daily",
		Timezone:              "UTC",
		MisfirePolicy:         dbackup.MisfireSkip,
		RetentionJSON:         `{"keep_last":5,"min_keep":1}`,
		FailureAlertThreshold: 1,
		NextRunAt:             &futureNext,
		Enabled:               true,
	}
	repo.MustInsertPolicy(t, pol)

	run, err := mod.startPolicyRunAsync(context.Background(), pol, tg, dbackup.TriggerManual, nil)
	if err != nil {
		t.Fatalf("startPolicyRunAsync for hub-local service_docker failed: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		got := repo.MustGetRun(t, run.ID)
		if got.State == dbackup.RunSucceeded {
			break
		}
		if got.State == dbackup.RunFailed || got.State == dbackup.RunCancelled {
			t.Fatalf("hub-local run unexpectedly ended in %s: %s %s", got.State, got.ErrorCode, got.ErrorDetail)
		}
		time.Sleep(10 * time.Millisecond)
	}
	gotRun := repo.MustGetRun(t, run.ID)
	if gotRun.State != dbackup.RunSucceeded {
		t.Fatalf("run state = %s, want succeeded", gotRun.State)
	}
	for time.Now().Before(deadline) && repo.HasLease(t, pol.ID) {
		time.Sleep(10 * time.Millisecond)
	}
	if repo.HasLease(t, pol.ID) {
		t.Fatal("policy lease must be released after hub-local run succeeds")
	}
	var snaps []dbackup.Snapshot
	_ = repo.Read(context.Background(), func(r port.BackupRepo) error {
		snaps, err = r.ListBackupSnapshots(pol.ID, false)
		return err
	})
	if len(snaps) != 1 {
		t.Fatalf("snapshots = %d, want 1", len(snaps))
	}
	blobs.mu.Lock()
	objCount := len(blobs.objs)
	blobs.mu.Unlock()
	if objCount < 2 {
		t.Fatalf("expected .acbk and .manifest.json uploaded, got %d objects", objCount)
	}
}

// Regression 2: Hub self-backup must pass buildPutOptions(tg) (including S3 Object Lock
// Retention and ConditionalCreate) to BOTH .acbk and .manifest.json uploads.
func TestHubBackupHonorsRetentionLockAndConditionalCreateOptions(t *testing.T) {
	t.Parallel()
	mod, repo, _, _ := newSpokeMod(t)
	blobs := newRecordingOptsBlobStore()
	tmpDir := t.TempDir()
	mod.Blobs = fixedBlobFactory{store: blobs}
	mod.Codec = fakeCodec{}
	mod.RecCodec = fakeRecCodec{}
	mod.Hub = fakeHub{tmpDir: tmpDir}
	mod.MasterKeys = fakeMKReader{}
	mod.TempDir = tmpDir

	_, pub, fp, err := mod.RecCodec.Generate()
	if err != nil {
		t.Fatal(err)
	}
	_ = repo.Write(context.Background(), func(r port.BackupRepo) error {
		return r.InsertRecoveryKey(dbackup.RecoveryKey{
			ID: "rk-1", Fingerprint: fp, PubX25519: pub, Active: true, CreatedAt: mod.Clock.Now().Unix(),
		})
	})

	secSealed, err := mod.Sealer.Seal(port.Binding{Table: "backup_targets", Row: "tg-worm", Purpose: "backup-target-secret"}, []byte(`{"access_key":"ak","secret_key":"sk"}`))
	if err != nil {
		t.Fatal(err)
	}
	tg := dbackup.Target{
		ID:                "tg-worm",
		Name:              "s3-worm",
		Kind:              dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","bucket":"b","region":"us-east-1","addressing":"path"}`,
		SecretSealed:      secSealed,
		TransferMode:      dbackup.TransferDirect,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalUnsupported,
		RetentionLockJSON: `{"mode":"s3_object_lock","lock_mode":"compliance","days":30}`,
		Enabled:           true,
	}
	repo.MustInsertTarget(t, tg)
	pol := dbackup.Policy{
		ID:                    "pol-hub-worm",
		Name:                  "hub-worm",
		SourceKind:            dbackup.SourceHubControl,
		SourceSpecJSON:        "{}",
		TargetID:              tg.ID,
		ScheduleExpr:          "@daily",
		Timezone:              "UTC",
		MisfirePolicy:         dbackup.MisfireSkip,
		RetentionJSON:         `{"keep_last":5,"min_keep":1}`,
		FailureAlertThreshold: 1,
		Enabled:               true,
	}
	repo.MustInsertPolicy(t, pol)

	if err := mod.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer mod.Stop()

	run, err := mod.startPolicyRunAsync(context.Background(), pol, tg, dbackup.TriggerManual, nil)
	if err != nil {
		t.Fatalf("startPolicyRunAsync: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		got := repo.MustGetRun(t, run.ID)
		if got.State == dbackup.RunSucceeded {
			break
		}
		if got.State == dbackup.RunFailed {
			t.Fatalf("hub backup failed: %s %s", got.ErrorCode, got.ErrorDetail)
		}
		time.Sleep(10 * time.Millisecond)
	}

	blobs.mu.Lock()
	defer blobs.mu.Unlock()
	if len(blobs.putOpts) != 2 {
		t.Fatalf("expected 2 PutStream calls (.acbk + .manifest.json), got %d", len(blobs.putOpts))
	}
	for k, opts := range blobs.putOpts {
		if opts.CreateOnly {
			t.Errorf("key %s: CreateOnly=true, want false (ConditionalUnsupported)", k)
		}
		if opts.Retention == nil || opts.Retention.Mode != "compliance" {
			t.Errorf("key %s: Retention=%+v, want compliance s3_object_lock", k, opts.Retention)
		}
	}
}

// Regression 3: finalizeSpokeBackupSuccess must re-read the current policy row
// instead of overwriting NextRunAt with the stale value captured at run start.
func TestSpokeSuccessPreservesUpdatedNextRunAt(t *testing.T) {
	t.Parallel()
	mod, repo, _, relay := newSpokeMod(t)
	relay.online["node-1"] = true
	if err := mod.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer mod.Stop()

	keySealed, _ := mod.Sealer.Seal(port.Binding{Table: "backup_targets", Row: "tg-sp", Purpose: "backup-target-key"}, bytes.Repeat([]byte{0x22}, 32))
	tg := dbackup.Target{
		ID: "tg-sp", Name: "s3-sp", Kind: dbackup.TargetS3,
		ConfigJSON:      `{"endpoint":"https://s3.example.com","bucket":"b","region":"us-east-1","addressing":"path"}`,
		TargetKeySealed: keySealed, TransferMode: dbackup.TransferDirect,
		NetworkScope: dbackup.NetworkPublic, ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)

	staleNext := int64(1_700_001_000)
	freshNext := int64(1_700_099_999)
	nodeID := "node-1"
	pol := dbackup.Policy{
		ID: "pol-sp", Name: "sp-pol", SourceKind: dbackup.SourceServiceDocker,
		NodeID: &nodeID, SourceSpecJSON: `{"service_name":"app"}`,
		TargetID: tg.ID, ScheduleExpr: "@daily", Timezone: "UTC",
		MisfirePolicy: dbackup.MisfireSkip, RetentionJSON: `{"keep_last":5,"min_keep":1}`,
		FailureAlertThreshold: 1, NextRunAt: &staleNext, Enabled: true,
	}
	repo.MustInsertPolicy(t, pol)

	run, _, err := mod.startSpokePolicyRunAsync(context.Background(), pol, tg, dbackup.TriggerManual, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Write(context.Background(), func(r port.BackupRepo) error {
		return r.UpdateBackupPolicySchedule(pol.ID, &freshNext, nil, mod.Clock.Now().Unix())
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mod.HandleBackupGrant(context.Background(), nodeID, run.ID, "backup.run"); err != nil {
		t.Fatal(err)
	}
	if err := mod.HandleBackupReport(context.Background(), nodeID, port.BackupNodeReport{
		RunID: run.ID, Phase: "succeeded", ManifestSHA256: "man-sha", CiphertextSHA256: "cip-sha", CiphertextBytes: 123,
	}); err != nil {
		t.Fatal(err)
	}

	gotPol := repo.MustGetPolicy(t, pol.ID)
	if gotPol.NextRunAt == nil || *gotPol.NextRunAt != freshNext {
		t.Fatalf("NextRunAt overwritten with stale value: got %v, want %d", gotPol.NextRunAt, freshNext)
	}
}

// Regression 4: gcLocalTempDir must remove stale ctl-snap-*.db residuals left
// by crashed Hub self-backups while sparing fresh ones.
func TestGCLocalTempDirCleansStaleCtlSnapResiduals(t *testing.T) {
	t.Parallel()
	clk := hostfake.NewClock(time.Unix(1_700_010_000, 0))
	tmpDir := t.TempDir()
	staleSnap := filepath.Join(tmpDir, "ctl-snap-crashed-1.db")
	freshSnap := filepath.Join(tmpDir, "ctl-snap-active-2.db")
	unrelated := filepath.Join(tmpDir, "other-file.db")
	for _, p := range []string{staleSnap, freshSnap, unrelated} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := clk.Now().Add(-2 * gcUploadGracePeriod)
	if err := os.Chtimes(staleSnap, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(unrelated, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	freshTime := clk.Now().Add(-5 * time.Minute)
	if err := os.Chtimes(freshSnap, freshTime, freshTime); err != nil {
		t.Fatal(err)
	}

	mod := &Module{Clock: clk, TempDir: tmpDir}
	mod.gcLocalTempDir(context.Background(), tmpDir, clk.Now())

	if _, err := os.Stat(staleSnap); !os.IsNotExist(err) {
		t.Fatalf("expected stale ctl-snap file removed, stat err=%v", err)
	}
	if _, err := os.Stat(freshSnap); err != nil {
		t.Fatalf("expected fresh ctl-snap file preserved, stat err=%v", err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatalf("expected unrelated file preserved, stat err=%v", err)
	}
}

// Regression 5: target.probe must redact sensitive/multiline error details before
// persisting probe_detail or returning it to callers.
func TestTargetProbeRedactsProbeDetail(t *testing.T) {
	t.Parallel()
	mod, repo, _, _ := newSpokeMod(t)
	blobs := newRecordingOptsBlobStore()
	blobs.probeFn = func(context.Context) (port.ProbeReport, error) {
		return port.ProbeReport{}, errors.New("failed with secret_key=super-secret-token\nline2")
	}
	mod.Blobs = fixedBlobFactory{store: blobs}

	secSealed, _ := mod.Sealer.Seal(port.Binding{Table: "backup_targets", Row: "tg-probe", Purpose: "backup-target-secret"}, []byte(`{"access_key":"ak","secret_key":"sk"}`))
	tg := dbackup.Target{
		ID: "tg-probe", Name: "s3-probe", Kind: dbackup.TargetS3,
		ConfigJSON:   `{"endpoint":"https://s3.example.com","bucket":"b","region":"us-east-1","addressing":"path"}`,
		SecretSealed: secSealed, TransferMode: dbackup.TransferDirect,
		NetworkScope: dbackup.NetworkPublic, ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)

	rawRes, err := mod.targets().probe(module.TypedCall[api.BackupIDParams]{
		Call:   &module.Call{Ctx: context.Background()},
		Params: &api.BackupIDParams{ID: tg.ID},
	})
	if err != nil {
		t.Fatalf("probe returned unexpected error: %v", err)
	}
	res := rawRes.(api.BackupTargetProbeResult)
	if strings.Contains(res.Detail, "super-secret-token") || strings.Contains(res.Detail, "\n") {
		t.Fatalf("probe detail leaked raw secret or newline: %q", res.Detail)
	}
}

// Regression 6: runStartHostCap must require runtimes.Docker ONLY for Hub-local
// service_docker policies, returning "" for hub_control, service_systemd_dir,
// host_paths, remote Spoke policies, and missing policies.
func TestRunStartHostCapMatrix(t *testing.T) {
	t.Parallel()
	repo := backupkit.NewSQLiteStore(t)
	repo.MustInsertTarget(t, dbackup.Target{ID: "tg-1", Name: "t1", Enabled: true})

	hubID := "hub-node-01"
	localAlias := "local"
	remoteID := "spoke-node-02"
	cases := []struct {
		name    string
		pol     dbackup.Policy
		wantCap string
	}{
		{
			name:    "hub-local service_docker (nil node_id)",
			pol:     dbackup.Policy{ID: "p-docker-nil", Name: "p1", SourceKind: dbackup.SourceServiceDocker, TargetID: "tg-1"},
			wantCap: runtimes.Docker,
		},
		{
			name:    "hub-local service_docker (local alias)",
			pol:     dbackup.Policy{ID: "p-docker-local", Name: "p2", SourceKind: dbackup.SourceServiceDocker, NodeID: &localAlias, TargetID: "tg-1"},
			wantCap: runtimes.Docker,
		},
		{
			name:    "hub-local service_docker (explicit hub node_id)",
			pol:     dbackup.Policy{ID: "p-docker-hub", Name: "p3", SourceKind: dbackup.SourceServiceDocker, NodeID: &hubID, TargetID: "tg-1"},
			wantCap: runtimes.Docker,
		},
		{
			name:    "remote spoke service_docker",
			pol:     dbackup.Policy{ID: "p-docker-spoke", Name: "p4", SourceKind: dbackup.SourceServiceDocker, NodeID: &remoteID, TargetID: "tg-1"},
			wantCap: "",
		},
		{
			name:    "hub_control self backup",
			pol:     dbackup.Policy{ID: "p-hub", Name: "p5", SourceKind: dbackup.SourceHubControl, TargetID: "tg-1"},
			wantCap: "",
		},
		{
			name:    "hub-local service_systemd_dir",
			pol:     dbackup.Policy{ID: "p-systemd", Name: "p6", SourceKind: dbackup.SourceServiceSystemdDir, TargetID: "tg-1"},
			wantCap: "",
		},
		{
			name:    "hub-local host_paths",
			pol:     dbackup.Policy{ID: "p-paths", Name: "p7", SourceKind: dbackup.SourceHostPaths, TargetID: "tg-1"},
			wantCap: "",
		},
	}
	for _, tc := range cases {
		repo.MustInsertPolicy(t, tc.pol)
	}

	mod := &Module{
		Store:       repo,
		Clock:       hostfake.NewClock(time.Unix(1_700_000_000, 0)),
		IDs:         ids.Random{},
		LocalNodeID: func() string { return hubID },
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mod.runStartHostCap(context.Background(), nil, &api.BackupRunStartParams{PolicyID: tc.pol.ID})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.wantCap {
				t.Fatalf("runStartHostCap = %q, want %q", got, tc.wantCap)
			}
		})
	}

	got, err := mod.runStartHostCap(context.Background(), nil, &api.BackupRunStartParams{PolicyID: "does-not-exist"})
	if err != nil || got != "" {
		t.Fatalf("missing policy: got (%q, %v), want empty/nil", got, err)
	}
}

type nonAtomicBlobStore struct {
	port.BlobStore
}

func (nonAtomicBlobStore) Capabilities() port.BlobCapabilities {
	return port.BlobCapabilities{AtomicCreateOnly: false}
}

func TestCheckCreateOnlyCapabilityRejectsNonAtomicBackend(t *testing.T) {
	t.Parallel()
	nonAtomic := nonAtomicBlobStore{}
	if err := port.CheckCreateOnly(nonAtomic, port.PutOptions{CreateOnly: true}); !errors.Is(err, port.ErrBlobPermanent) {
		t.Fatalf("CreateOnly=true on non-atomic backend = %v, want ErrBlobPermanent", err)
	}
	if err := port.CheckCreateOnly(nonAtomic, port.PutOptions{CreateOnly: false}); err != nil {
		t.Fatalf("CreateOnly=false on non-atomic backend = %v, want nil", err)
	}
	atomic := &recordingOptsBlobStore{}
	if err := port.CheckCreateOnly(atomic, port.PutOptions{CreateOnly: true}); err != nil {
		t.Fatalf("CreateOnly=true on atomic backend = %v, want nil", err)
	}
}
