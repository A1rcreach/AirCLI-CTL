package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
)

const localPartPrefix = ".acbk-part-"

// fsDirFactory is a counting BlobStoreFactory whose stores operate on the real
// directory named by a filesystem target's config path, so a Hub-side open of a
// Spoke-local path that happens to exist on the Hub would really touch files.
type fsDirFactory struct {
	mu    sync.Mutex
	opens map[string]int
}

func (f *fsDirFactory) Open(_ context.Context, tg dbackup.Target, _ []byte) (port.BlobStore, error) {
	f.mu.Lock()
	if f.opens == nil {
		f.opens = map[string]int{}
	}
	f.opens[tg.ID]++
	f.mu.Unlock()
	var cfg dbackup.FilesystemConfig
	if err := json.Unmarshal([]byte(tg.ConfigJSON), &cfg); err != nil {
		return nil, err
	}
	if _, err := os.Stat(cfg.Path); err != nil {
		return nil, err
	}
	return &dirBlobStore{root: cfg.Path}, nil
}

type dirBlobStore struct{ root string }

func (d *dirBlobStore) path(key string) string { return filepath.Join(d.root, filepath.FromSlash(key)) }

func (d *dirBlobStore) PutStream(_ context.Context, key string, r io.Reader, _ port.PutOptions) (port.ObjectMeta, error) {
	p := d.path(key)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return port.ObjectMeta{}, err
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return port.ObjectMeta{}, err
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return port.ObjectMeta{}, err
	}
	return port.ObjectMeta{Key: key, Size: int64(len(b))}, nil
}

func (d *dirBlobStore) GetStream(_ context.Context, key string) (io.ReadCloser, port.ObjectMeta, error) {
	f, err := os.Open(d.path(key))
	if err != nil {
		return nil, port.ObjectMeta{}, err
	}
	return f, port.ObjectMeta{Key: key}, nil
}

func (d *dirBlobStore) Head(_ context.Context, key string) (port.ObjectMeta, bool, error) {
	st, err := os.Stat(d.path(key))
	if err != nil {
		return port.ObjectMeta{}, false, nil
	}
	return port.ObjectMeta{Key: key, Size: st.Size()}, true, nil
}

func (d *dirBlobStore) List(_ context.Context, _ string) iter.Seq2[port.ObjectMeta, error] {
	return func(func(port.ObjectMeta, error) bool) {}
}

func (d *dirBlobStore) Delete(_ context.Context, key string) error {
	if err := os.Remove(d.path(key)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (d *dirBlobStore) ListIncompleteUploads(_ context.Context, prefix string) ([]port.IncompleteUpload, error) {
	var out []port.IncompleteUpload
	err := filepath.WalkDir(d.root, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasPrefix(e.Name(), localPartPrefix) {
			return err
		}
		rel, _ := filepath.Rel(d.root, p)
		rel = filepath.ToSlash(rel)
		if prefix != "" && !strings.HasPrefix(rel, prefix) {
			return nil
		}
		info, ierr := e.Info()
		if ierr != nil {
			return ierr
		}
		out = append(out, port.IncompleteUpload{Key: rel, UploadID: e.Name(), InitiatedAt: info.ModTime().UTC()})
		return nil
	})
	return out, err
}

func (d *dirBlobStore) AbortUpload(ctx context.Context, u port.IncompleteUpload) error {
	return d.Delete(ctx, u.Key)
}

func (d *dirBlobStore) Probe(_ context.Context) (port.ProbeReport, error) {
	return port.ProbeReport{Reachable: true}, nil
}

func (f *fsDirFactory) openCount(id string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.opens[id]
}

func relayTarget(id string) dbackup.Target {
	return dbackup.Target{
		ID: id, Name: id, Kind: dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"bkt","prefix":"p","addressing":"path"}`,
		SecretSealed:      []byte("sealed:secret"),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
}

func seedSpokeRun(t *testing.T, repo *backupkit.SQLiteStore, pol dbackup.Policy, runID, token string, now time.Time, state dbackup.RunState) dbackup.Run {
	t.Helper()
	pid := pol.ID
	run := dbackup.Run{
		ID: runID, PolicyID: &pid, PolicyName: pol.Name, NodeID: pol.NodeID, State: state,
		LeaseToken: token, CreatedAt: now.Unix(),
	}
	repo.MustInsertRun(t, run)
	repo.MustAcquireLease(t, dbackup.Lease{
		PolicyID: pol.ID, RunID: run.ID, LeaseToken: token, LeasedUntil: now.Add(2 * time.Minute).Unix(),
	})
	return run
}

// P1-1: a failed success-commit on a hub_relay Spoke run must converge the run
// to failed, release the lease and roll back the objects this run uploaded.
func TestFinalizeSpokeCommitFailureConvergesRunAndRollsBackRelayObjects(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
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
		Store: failStore, Clock: clk, IDs: ids.Random{Clock: clk}, Sealer: fakeSealer{}, Blobs: fakeBlobFactory{store: bs}, Codec: fakeCodec{},
		spokes: spokeRegistry{work: map[string]*spokeWorkEntry{}},
	}
	entry := &spokeWorkEntry{
		id: run.ID, snapshotID: "s-new", objectKey: "p/inst-test/pol-relay/new.acbk",
		manifestKey: "p/inst-test/pol-relay/new.manifest.json", policy: pol, target: tg, run: run,
		nodeID: node, installationID: "inst-test", doneCh: make(chan error, 1),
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
	if _, ok := bs.objs[entry.objectKey]; ok {
		t.Fatal("expected uploaded .acbk rolled back")
	}
	if _, ok := bs.objs[entry.manifestKey]; ok {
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
	ctx := context.Background()
	clk := &fakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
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
		Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, Sealer: fakeSealer{}, Blobs: fakeBlobFactory{store: bs}, Codec: fakeCodec{},
		spokes: spokeRegistry{work: map[string]*spokeWorkEntry{}},
	}
	entry := &spokeWorkEntry{
		id: run.ID, snapshotID: "s-new", objectKey: "k-new.acbk", manifestKey: "k-new.manifest.json",
		policy: pol, target: tg, run: run, nodeID: node, installationID: "inst-test",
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
	ctx := context.Background()
	clk := &fakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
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
	m := &Module{Store: failStore, Clock: clk, IDs: ids.Random{Clock: clk}, Sealer: fakeSealer{}, Blobs: fakeBlobFactory{store: bs}, Codec: fakeCodec{}, spokes: spokeRegistry{work: map[string]*spokeWorkEntry{}}}
	entry := &spokeWorkEntry{id: run.ID, snapshotID: "s-new", objectKey: "k.acbk", manifestKey: "k.manifest.json", policy: pol, target: tg, run: run, nodeID: node}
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

func spokeLocalFixture(t *testing.T, repo *backupkit.SQLiteStore, clk *fakeClock) (dbackup.Target, dbackup.Policy, string, string) {
	t.Helper()
	dir := t.TempDir()
	node := "spoke-1"
	cfg, _ := json.Marshal(dbackup.FilesystemConfig{Path: dir})
	tg := dbackup.Target{
		ID: "tg-local", Name: "spoke-local", Kind: dbackup.TargetFilesystem, NodeID: &node,
		ConfigJSON: string(cfg), TransferMode: dbackup.TransferDirect, NetworkScope: dbackup.NetworkPrivateAllowed,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`, Enabled: true,
	}
	pol := dbackup.Policy{
		ID: "pol-local", Name: "spoke-local-pol", SourceKind: dbackup.SourceHostPaths, NodeID: &node, TargetID: tg.ID,
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, FailureAlertThreshold: 1, Enabled: true,
		ChainAnchorSHA256: strings.Repeat("a", 64), ChainHeadSHA256: strings.Repeat("b", 64),
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	// Files that live on the Hub at the same path: a stale partial upload, an
	// old snapshot object and its tombstone.
	snapDir := filepath.Join(dir, "inst-test", pol.ID, "snapshots")
	tombDir := filepath.Join(dir, "inst-test", pol.ID, "tombstones")
	_ = os.MkdirAll(snapDir, 0o700)
	_ = os.MkdirAll(tombDir, 0o700)
	part := filepath.Join(snapDir, ".acbk-part-stale")
	obj := filepath.Join(snapDir, "old.acbk")
	tomb := filepath.Join(tombDir, "s-dead.json")
	for _, f := range []string{part, obj, tomb} {
		if err := os.WriteFile(f, []byte("hub-local-file"), 0o600); err != nil {
			t.Fatal(err)
		}
		old := clk.Now().Add(-5 * time.Hour)
		_ = os.Chtimes(f, old, old)
	}
	deletedAt := clk.Now().Add(-4 * time.Hour).Unix()
	tombKey := "inst-test/" + pol.ID + "/tombstones/s-dead.json"
	repo.MustInsertSnapshot(t, dbackup.Snapshot{
		ID: "s-dead", PolicyID: pol.ID, TargetID: tg.ID, ObjectKey: "inst-test/" + pol.ID + "/snapshots/dead.acbk",
		ManifestSHA256: strings.Repeat("c", 64), PrevManifestSHA256: pol.ChainAnchorSHA256,
		DeletedAt: &deletedAt, TombstoneKey: &tombKey, CreatedAt: deletedAt - 10,
	})
	repo.MustInsertSnapshot(t, dbackup.Snapshot{
		ID: "s-old", PolicyID: pol.ID, TargetID: tg.ID, ObjectKey: "inst-test/" + pol.ID + "/snapshots/old.acbk",
		ManifestKey: "inst-test/" + pol.ID + "/manifests/old.manifest.json", ManifestSHA256: strings.Repeat("d", 64),
		CreatedAt: clk.Now().Add(-3 * time.Hour).Unix(),
	})
	return tg, pol, part, obj
}

func assertFilesExist(t *testing.T, files ...string) {
	t.Helper()
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("Hub-local file %s must be untouched: %v", f, err)
		}
	}
}

// P1-2: Hub GC must skip filesystem+direct targets entirely.
func TestRunGCSkipsSpokeLocalFilesystemDirectTarget(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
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

// P1-2: retention after a Spoke success must not open a filesystem+direct target on the Hub.
func TestFinalizeSpokeSuccessSkipsRetentionOnSpokeLocalTarget(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	repo := backupkit.NewSQLiteStore(t)
	tg, pol, _, obj := spokeLocalFixture(t, repo, clk)
	run := seedSpokeRun(t, repo, pol, "run-1", "tok-1", clk.Now(), dbackup.RunRunning)
	fac := &fsDirFactory{}
	aud := &recordingAuditor{}
	m := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, Blobs: fac, Codec: newRealCodec(), Audit: aud, spokes: spokeRegistry{work: map[string]*spokeWorkEntry{}}}
	entry := &spokeWorkEntry{
		id: run.ID, snapshotID: "s-new", objectKey: "inst-test/pol-local/snapshots/new.acbk",
		manifestKey: "inst-test/pol-local/manifests/new.manifest.json", policy: pol, target: tg, run: run,
		nodeID: "spoke-1", installationID: "inst-test",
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

type tempObservingHostStream struct {
	calls   int
	observe func()
}

func (h *tempObservingHostStream) StreamBackup(_ context.Context, _ port.HostBackupStreamRequest) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(nil)), nil
}

func (h *tempObservingHostStream) StreamRestore(_ context.Context, _ port.HostRestoreStreamRequest, r io.Reader) (string, error) {
	h.calls++
	if h.observe != nil {
		h.observe()
	}
	_, err := io.Copy(io.Discard, r)
	return "container-new", err
}

func countPrefix(t *testing.T, dir, prefix string) int {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), prefix) {
			n++
		}
	}
	return n
}

// P2-2: decrypted service plaintext must land in the Hub temp dir that GC sweeps.
func TestLocalServiceRestorePlaintextLandsInHubTempDir(t *testing.T) {
	mod, repo, bs, _ := newSpokeMod(t)
	hubDir := t.TempDir()
	mod.Hub = fakeHub{tmpDir: hubDir}
	host := &tempObservingHostStream{}
	mod.HostStream = host
	ctx := context.Background()
	targetKey := bytes.Repeat([]byte{0x11}, 32)
	tg := dbackup.Target{
		ID: "tg-local", Name: "local", Kind: dbackup.TargetFilesystem,
		ConfigJSON: `{"path":"/tmp/x","prefix":"p"}`, TargetKeySealed: append([]byte("sealed:"), targetKey...),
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
			if e.kind == dn.WorkBackupRestore {
				out[id] = true
			}
		}
		return out
	}
	waitNew := func(known map[string]bool) string {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			for id := range restoreIDs() {
				if !known[id] {
					return id
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("timed out waiting for restore work")
		return ""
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
	if err := mod.HandleBackupReport(context.Background(), spokeID, port.BackupNodeReport{RunID: idB, Kind: string(dn.WorkBackupRestore), Phase: "succeeded"}); err != nil {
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
