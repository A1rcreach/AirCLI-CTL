package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	daudit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dnotify "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

type fakeRecCodec struct{}

func (fakeRecCodec) Generate() ([]byte, []byte, string, error) {
	seed := bytes.Repeat([]byte{0x11}, 32)
	pub := bytes.Repeat([]byte{0x22}, 32)
	return seed, pub, fingerprintPub(pub), nil
}

func (fakeRecCodec) EncodeBech32(_ []byte) (string, error) { return "airk1test", nil }

func (fakeRecCodec) EncodeMnemonic(_ []byte) (string, error) { return "abandon abandon", nil }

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

func (s *memBlobStore) Capabilities() port.BlobCapabilities {
	return port.BlobCapabilities{AtomicCreateOnly: true}
}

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

func (h fakeHub) TempDir() string { return h.tmpDir }

func (h fakeHub) ServiceConfigPath() string { return "" }

func (h fakeHub) DBSizeBytes() (int64, error) { return 1024, nil }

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

type slowDeleteBlobStore struct {
	deleteStarted chan struct{}
	deleteEnded   chan error
}

func (s *slowDeleteBlobStore) PutStream(_ context.Context, key string, r io.Reader, _ port.PutOptions) (port.ObjectMeta, error) {
	b, _ := io.ReadAll(r)
	return port.ObjectMeta{Key: key, Size: int64(len(b))}, nil
}

func (s *slowDeleteBlobStore) GetStream(_ context.Context, _ string) (io.ReadCloser, port.ObjectMeta, error) {
	return nil, port.ObjectMeta{}, errors.New("unused")
}

func (s *slowDeleteBlobStore) Head(_ context.Context, _ string) (port.ObjectMeta, bool, error) {
	return port.ObjectMeta{}, false, nil
}

func (s *slowDeleteBlobStore) List(_ context.Context, _ string) iter.Seq2[port.ObjectMeta, error] {
	return func(func(port.ObjectMeta, error) bool) {}
}

func (s *slowDeleteBlobStore) Delete(ctx context.Context, _ string) error {
	select {
	case s.deleteStarted <- struct{}{}:
	default:
	}
	<-ctx.Done()
	select {
	case s.deleteEnded <- ctx.Err():
	default:
	}
	return ctx.Err()
}

func (s *slowDeleteBlobStore) ListIncompleteUploads(_ context.Context, _ string) ([]port.IncompleteUpload, error) {
	return nil, nil
}

func (s *slowDeleteBlobStore) AbortUpload(_ context.Context, _ port.IncompleteUpload) error {
	return nil
}

func (s *slowDeleteBlobStore) Capabilities() port.BlobCapabilities {
	return port.BlobCapabilities{AtomicCreateOnly: true}
}

func (s *slowDeleteBlobStore) Probe(_ context.Context) (port.ProbeReport, error) {
	return port.ProbeReport{Reachable: true}, nil
}

type failingHostStreamer struct{ err error }

func (f failingHostStreamer) StreamBackup(_ context.Context, _ port.HostBackupStreamRequest) (io.ReadCloser, error) {
	return nil, f.err
}

func (f failingHostStreamer) StreamRestore(_ context.Context, _ port.HostRestoreStreamRequest, _ io.Reader) (string, error) {
	return "", f.err
}

type failingProbeBlobStore struct {
	*richBlobStore
	probeErr error
}

func (f *failingProbeBlobStore) Open(_ context.Context, _ dbackup.Target, _ []byte) (port.BlobStore, error) {
	return f, nil
}

func (f *failingProbeBlobStore) Capabilities() port.BlobCapabilities {
	return port.BlobCapabilities{AtomicCreateOnly: true}
}

func (f *failingProbeBlobStore) Probe(_ context.Context) (port.ProbeReport, error) {
	return port.ProbeReport{Reachable: false, Detail: f.probeErr.Error()}, f.probeErr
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

func (d *dirBlobStore) Capabilities() port.BlobCapabilities {
	return port.BlobCapabilities{AtomicCreateOnly: true}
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
		SecretSealed:      sealTargetSecret(id, []byte("secret")),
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

func spokeLocalFixture(t *testing.T, repo *backupkit.SQLiteStore, clk *hostfake.Clock) (dbackup.Target, dbackup.Policy, string, string) {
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

type recordingNotifier struct {
	mu      sync.Mutex
	signals []dnotify.AlertSignal
}

func (n *recordingNotifier) Emit(_ context.Context, sig dnotify.AlertSignal) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.signals = append(n.signals, sig)
	return nil
}

func (n *recordingNotifier) snapshot() []dnotify.AlertSignal {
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

func (s *richBlobStore) Capabilities() port.BlobCapabilities {
	return port.BlobCapabilities{AtomicCreateOnly: true}
}

func (s *richBlobStore) Probe(_ context.Context) (port.ProbeReport, error) {
	return port.ProbeReport{Reachable: true}, nil
}

func newRealCodec() port.BackupCodec {
	return backupkit.NewCodec(&hostfake.IDs{})
}

func putTestSnapshot(t *testing.T, bs *richBlobStore, repo *backupkit.SQLiteStore, polID, tgID, snapID, prevSHA string, createdAt int64) dbackup.Snapshot {
	t.Helper()
	snap := backupkit.WriteACBKSnapshot(t, bs, newRealCodec(), &hostfake.IDs{}, polID, tgID, snapID, prevSHA, createdAt)
	repo.MustInsertSnapshot(t, snap)
	return snap
}

type fakeTempHub struct {
	port.HubSnapshotter
	dir string
}

func (f fakeTempHub) TempDir() string { return f.dir }

const stage3Wait = 5 * time.Second

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(stage3Wait):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// waitSpokesStopped spins until cancelAll has marked the spoke registry stopped.
func waitSpokesStopped(t *testing.T, m *Module) {
	t.Helper()
	deadline := time.Now().Add(stage3Wait)
	for {
		m.spokes.mu.Lock()
		stopped := m.spokes.stopped
		m.spokes.mu.Unlock()
		if stopped {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("Stop() never marked spoke registry stopped")
		}
		runtime.Gosched()
	}
}

// gateReadStore blocks the first Read carrying a cancellable run context until
// that context ends, exposing the context executePolicyVerify runs under.
type gateReadStore struct {
	port.UnitOfWork[port.BackupRepo]
	entered chan context.Context
	once    sync.Once
}

type observerFunc func(runID string)

func (f observerFunc) AfterBeginInflight(runID string) { f(runID) }

func (g *gateReadStore) Read(ctx context.Context, fn func(port.BackupRepo) error) error {
	blocked := false
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && ctx.Done() != nil {
		g.once.Do(func() { blocked = true })
	}
	if blocked {
		g.entered <- ctx
		<-ctx.Done()
		return ctx.Err()
	}
	return g.UnitOfWork.Read(ctx, fn)
}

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

func newSpokeMod(t *testing.T) (*Module, *backupkit.SQLiteStore, *memBlobStore, *fakeRelay) {
	t.Helper()
	clk := hostfake.NewClock(time.Unix(1798000000, 0).UTC())
	repo := backupkit.NewSQLiteStore(t)
	bs := newMemBlobStore()
	relay := &fakeRelay{
		online:     map[string]bool{"spoke-1": true},
		relayBlobs: map[string][]byte{},
	}
	mod := &Module{
		Store:  repo,
		Sealer: &hostfake.Sealer{},
		Clock:  clk,
		IDs:    ids.Random{Clock: clock.System{}},
		Blobs:  fakeBlobFactory{store: bs},
		Codec:  fakeCodec{},
		Relay:  relay,
	}
	return mod, repo, bs, relay
}

type recordingHostStream struct {
	restoreCalls atomic.Int64
	lastPlain    []byte
}

func (h *recordingHostStream) StreamBackup(_ context.Context, _ port.HostBackupStreamRequest) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(nil)), nil
}

func (h *recordingHostStream) StreamRestore(_ context.Context, _ port.HostRestoreStreamRequest, r io.Reader) (string, error) {
	h.restoreCalls.Add(1)
	b, err := io.ReadAll(r)
	h.lastPlain = b
	return "container-new", err
}

type failDecodeCodec struct {
	fakeCodec
	err error
}

func (c failDecodeCodec) DecodeServiceToTempFile(r io.Reader, targetKey []byte, tempDir string) (string, error) {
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

func (c failDecodeCodec) DecodeServiceStream(r io.Reader, w io.Writer, key []byte) (port.ServiceDecodeResult, error) {
	_, _ = io.Copy(io.Discard, r)
	if c.err != nil {
		_, _ = w.Write([]byte("partial-plaintext-before-tag-failure"))
		return port.ServiceDecodeResult{}, c.err
	}
	return c.fakeCodec.DecodeServiceStream(bytes.NewReader(nil), w, key)
}

func sealTargetSecret(targetID string, plain []byte) []byte {
	out, err := (&hostfake.Sealer{}).Seal(port.Binding{Table: "backup_targets", Row: targetID, Purpose: "backup-target-secret"}, plain)
	if err != nil {
		panic(err)
	}
	return out
}

func sealTargetKey(targetID string, plain []byte) []byte {
	out, err := (&hostfake.Sealer{}).Seal(port.Binding{Table: "backup_targets", Row: targetID, Purpose: "backup-target-key"}, plain)
	if err != nil {
		panic(err)
	}
	return out
}
