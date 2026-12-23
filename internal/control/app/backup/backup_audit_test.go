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
	"maps"
	"slices"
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
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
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

type fakeRepo struct {
	mu             sync.Mutex
	recKey         *dbackup.RecoveryKey
	targets        map[string]dbackup.Target
	policies       map[string]dbackup.Policy
	runs           map[string]dbackup.Run
	leases         map[string]dbackup.Lease
	snapshots      map[string]dbackup.Snapshot
	failInsertSnap bool
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{
		targets:   map[string]dbackup.Target{},
		policies:  map[string]dbackup.Policy{},
		runs:      map[string]dbackup.Run{},
		leases:    map[string]dbackup.Lease{},
		snapshots: map[string]dbackup.Snapshot{},
	}
}

func (f *fakeRepo) Read(_ context.Context, fn func(port.BackupRepo) error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fn(f)
}

func (f *fakeRepo) Write(_ context.Context, fn func(port.BackupRepo) error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	runsSnap := maps.Clone(f.runs)
	snapsSnap := maps.Clone(f.snapshots)
	polsSnap := maps.Clone(f.policies)
	leasesSnap := maps.Clone(f.leases)
	if err := fn(f); err != nil {
		f.runs = runsSnap
		f.snapshots = snapsSnap
		f.policies = polsSnap
		f.leases = leasesSnap
		return err
	}
	return nil
}

func (f *fakeRepo) BackupStartupState() (dbackup.StartupState, error) {
	var st dbackup.StartupState
	for _, p := range f.policies {
		if p.Enabled && f.targets[p.TargetID].Enabled {
			st.EnabledCount++
		}
	}
	for _, r := range f.runs {
		if r.State == dbackup.RunPending || r.State == dbackup.RunRunning {
			st.HasOrphans = true
		}
	}
	if len(f.leases) > 0 {
		st.HasOrphans = true
	}
	return st, nil
}
func (f *fakeRepo) InstallationID() (string, error) { return "inst-test", nil }
func (f *fakeRepo) ActiveRecoveryKey() (dbackup.RecoveryKey, bool, error) {
	if f.recKey == nil {
		return dbackup.RecoveryKey{}, false, nil
	}
	return *f.recKey, true, nil
}
func (f *fakeRepo) ListRecoveryKeys() ([]dbackup.RecoveryKey, error) { return nil, nil }
func (f *fakeRepo) InsertRecoveryKey(k dbackup.RecoveryKey) error    { f.recKey = &k; return nil }
func (f *fakeRepo) RetireActiveRecoveryKeys(_ int64) error           { f.recKey = nil; return nil }
func (f *fakeRepo) CountSnapshotsByRecoveryFP(_ string) (int, error) { return 0, nil }
func (f *fakeRepo) ListBackupTargets() ([]dbackup.Target, error) {
	out := make([]dbackup.Target, 0, len(f.targets))
	for _, t := range f.targets {
		out = append(out, t)
	}
	return out, nil
}
func (f *fakeRepo) GetBackupTarget(id string) (dbackup.Target, bool, error) {
	t, ok := f.targets[id]
	return t, ok, nil
}
func (f *fakeRepo) InsertBackupTarget(t dbackup.Target) error { f.targets[t.ID] = t; return nil }
func (f *fakeRepo) UpdateBackupTarget(t dbackup.Target) error { f.targets[t.ID] = t; return nil }
func (f *fakeRepo) UpdateBackupTargetProbe(id string, state dbackup.ProbeState, detail string, at int64) error {
	t := f.targets[id]
	t.ProbeState, t.ProbeDetail, t.ProbedAt = state, detail, &at
	f.targets[id] = t
	return nil
}
func (f *fakeRepo) DeleteBackupTarget(id string) error { delete(f.targets, id); return nil }
func (f *fakeRepo) ListBackupPolicies() ([]dbackup.Policy, error) {
	out := make([]dbackup.Policy, 0, len(f.policies))
	for _, p := range f.policies {
		out = append(out, p)
	}
	return out, nil
}
func (f *fakeRepo) ListBackupPoliciesByTarget(targetID string) ([]dbackup.Policy, error) {
	var out []dbackup.Policy
	for _, p := range f.policies {
		if p.TargetID == targetID {
			out = append(out, p)
		}
	}
	return out, nil
}
func (f *fakeRepo) GetBackupPolicy(id string) (dbackup.Policy, bool, error) {
	p, ok := f.policies[id]
	return p, ok, nil
}
func (f *fakeRepo) InsertBackupPolicy(p dbackup.Policy) error { f.policies[p.ID] = p; return nil }
func (f *fakeRepo) UpdateBackupPolicy(p dbackup.Policy) error { f.policies[p.ID] = p; return nil }
func (f *fakeRepo) SetBackupPolicyEnabled(id string, enabled bool, nextRunAt, nextVerifyAt *int64, updatedAt int64) error {
	p := f.policies[id]
	p.Enabled, p.NextRunAt, p.NextVerifyAt, p.UpdatedAt = enabled, nextRunAt, nextVerifyAt, updatedAt
	f.policies[id] = p
	return nil
}
func (f *fakeRepo) UpdateBackupPolicyAfterRun(id string, lastRunAt int64, nextRunAt *int64, cf int, ch string, updatedAt int64) error {
	p := f.policies[id]
	p.LastRunAt, p.NextRunAt, p.ConsecutiveFailures, p.ChainHeadSHA256, p.UpdatedAt = &lastRunAt, nextRunAt, cf, ch, updatedAt
	f.policies[id] = p
	return nil
}
func (f *fakeRepo) UpdateBackupPolicyChainAnchor(id, chainAnchor string, updatedAt int64) error {
	if p, ok := f.policies[id]; ok {
		p.ChainAnchorSHA256 = chainAnchor
		p.UpdatedAt = updatedAt
		f.policies[id] = p
	}
	return nil
}
func (f *fakeRepo) UpdateBackupPolicySchedule(id string, nextRunAt, nextVerifyAt *int64, updatedAt int64) error {
	p := f.policies[id]
	p.NextRunAt, p.NextVerifyAt, p.UpdatedAt = nextRunAt, nextVerifyAt, updatedAt
	f.policies[id] = p
	return nil
}
func (f *fakeRepo) DeleteBackupPolicy(id string) error { delete(f.policies, id); return nil }
func (f *fakeRepo) InsertBackupRun(r dbackup.Run) error {
	f.runs[r.ID] = r
	return nil
}
func (f *fakeRepo) GetBackupRun(id string) (dbackup.Run, bool, error) {
	r, ok := f.runs[id]
	return r, ok, nil
}
func (f *fakeRepo) ListBackupRuns(_ string, _ int) ([]dbackup.Run, error) { return nil, nil }
func (f *fakeRepo) ListActiveBackupRuns() ([]dbackup.Run, error) {
	var out []dbackup.Run
	for _, r := range f.runs {
		if r.State == dbackup.RunPending || r.State == dbackup.RunRunning {
			out = append(out, r)
		}
	}
	return out, nil
}
func (f *fakeRepo) TransitionBackupRun(id, leaseToken string, ev dbackup.RunEvent, patch port.RunPatch) (bool, error) {
	tr, err := dbackup.ResolveRunTransition(ev)
	if err != nil {
		return false, err
	}
	r, ok := f.runs[id]
	if !ok || r.LeaseToken != leaseToken || !slices.Contains(tr.From, r.State) {
		return false, nil
	}
	r.State = tr.To
	r.BytesWritten = patch.BytesWritten
	r.ErrorCode = patch.ErrorCode
	r.ErrorDetail = redact.Line(patch.ErrorDetail)
	if patch.StartedAt != nil {
		r.StartedAt = patch.StartedAt
	}
	if patch.FinishedAt != nil {
		r.FinishedAt = patch.FinishedAt
	}
	f.runs[id] = r
	return true, nil
}
func (f *fakeRepo) RequestBackupRunCancel(_ string) (bool, error) { return true, nil }
func (f *fakeRepo) RecoverAllInflightBackupRuns(now int64) ([]dbackup.Run, error) {
	var out []dbackup.Run
	for id, r := range f.runs {
		if r.State == dbackup.RunPending || r.State == dbackup.RunRunning {
			r.State = dbackup.RunInterrupted
			r.FinishedAt = &now
			r.ErrorCode = "interrupted"
			f.runs[id] = r
			out = append(out, r)
		}
	}
	clear(f.leases)
	return out, nil
}
func (f *fakeRepo) RecoverOrphanBackupRuns(now int64) ([]dbackup.Run, error) {
	var out []dbackup.Run
	for id, r := range f.runs {
		if r.State != dbackup.RunPending && r.State != dbackup.RunRunning {
			continue
		}
		var hasActiveLease bool
		for _, l := range f.leases {
			if l.RunID == id && l.LeasedUntil > now {
				hasActiveLease = true
			}
		}
		if !hasActiveLease {
			r.State = dbackup.RunInterrupted
			r.FinishedAt = &now
			r.ErrorCode = "interrupted"
			f.runs[id] = r
			out = append(out, r)
		}
	}
	for pid, l := range f.leases {
		if l.LeasedUntil <= now {
			delete(f.leases, pid)
		}
	}
	return out, nil
}
func (f *fakeRepo) AcquireBackupLease(l dbackup.Lease) (bool, error) {
	if _, exists := f.leases[l.PolicyID]; exists {
		return false, nil
	}
	f.leases[l.PolicyID] = l
	return true, nil
}
func (f *fakeRepo) RenewBackupLease(policyID, leaseToken string, leasedUntil int64) (bool, error) {
	l, ok := f.leases[policyID]
	if !ok || l.LeaseToken != leaseToken {
		return false, nil
	}
	l.LeasedUntil = leasedUntil
	f.leases[policyID] = l
	return true, nil
}
func (f *fakeRepo) ReleaseBackupLease(policyID, leaseToken string) error {
	if l, ok := f.leases[policyID]; ok && l.LeaseToken == leaseToken {
		delete(f.leases, policyID)
	}
	return nil
}
func (f *fakeRepo) InsertBackupSnapshot(s dbackup.Snapshot) error {
	if f.failInsertSnap {
		return errors.New("injected db commit failure")
	}
	f.snapshots[s.ID] = s
	return nil
}
func (f *fakeRepo) GetBackupSnapshot(id string) (dbackup.Snapshot, bool, error) {
	s, ok := f.snapshots[id]
	return s, ok, nil
}
func (f *fakeRepo) ListBackupSnapshots(policyID string, includeDeleted bool) ([]dbackup.Snapshot, error) {
	var out []dbackup.Snapshot
	for _, s := range f.snapshots {
		if s.PolicyID == policyID && (includeDeleted || s.DeletedAt == nil) {
			out = append(out, s)
		}
	}
	return out, nil
}
func (f *fakeRepo) TransitionBackupSnapshotVerify(id string, to dbackup.VerifyState, verifiedAt int64) (bool, error) {
	preds, err := dbackup.ValidVerifyPredecessors(to)
	if err != nil {
		return false, err
	}
	s, ok := f.snapshots[id]
	if !ok || s.DeletedAt != nil || !slices.Contains(preds, s.VerifyState) {
		return false, nil
	}
	s.VerifyState = to
	s.VerifiedAt = &verifiedAt
	f.snapshots[id] = s
	return true, nil
}
func (f *fakeRepo) SetBackupSnapshotPinned(_ string, _ bool) error { return nil }
func (f *fakeRepo) MarkBackupSnapshotDeleted(id string, deletedAt int64, tombstoneKey string) error {
	s := f.snapshots[id]
	s.DeletedAt = &deletedAt
	s.TombstoneKey = &tombstoneKey
	f.snapshots[id] = s
	return nil
}
func (f *fakeRepo) ClearBackupSnapshotTombstone(id string) error {
	if s, ok := f.snapshots[id]; ok {
		s.TombstoneKey = nil
		f.snapshots[id] = s
	}
	return nil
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
	repo := newFakeRepo()
	clk := &fakeClock{now: time.Unix(1000, 0)}
	pid := "pol-1"
	repo.runs["run-active"] = dbackup.Run{ID: "run-active", PolicyID: &pid, State: dbackup.RunRunning, LeaseToken: "tok1"}
	repo.leases[pid] = dbackup.Lease{PolicyID: pid, RunID: "run-active", LeaseToken: "tok1", LeasedUntil: 1120} // still future!

	mod := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}}
	if err := mod.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer mod.Stop()

	if repo.runs["run-active"].State != dbackup.RunInterrupted {
		t.Fatalf("expected active run reaped on fast restart, got %s", repo.runs["run-active"].State)
	}
	if len(repo.leases) != 0 {
		t.Fatalf("expected all leases cleared on fast restart, got %+v", repo.leases)
	}

	// Now insert a run with an expired lease and verify tickScheduled reaps it.
	repo.runs["run-expired"] = dbackup.Run{ID: "run-expired", PolicyID: &pid, State: dbackup.RunRunning, LeaseToken: "tok2"}
	repo.leases[pid] = dbackup.Lease{PolicyID: pid, RunID: "run-expired", LeaseToken: "tok2", LeasedUntil: 999}
	if _, err := mod.tickScheduled(context.Background()); err != nil {
		t.Fatal(err)
	}
	if repo.runs["run-expired"].State != dbackup.RunInterrupted || len(repo.leases) != 0 {
		t.Fatalf("expected expired lease reaped in tickScheduled: run=%+v leases=%+v", repo.runs["run-expired"], repo.leases)
	}
}

// P1 #3: Concurrent Stop() vs trackInflightStart never panics, and rapid enable/disable leaves no dead scheduler.
func TestSchedulerLoopExitNoTOCTOUAndStopInflightNoRace(t *testing.T) {
	repo := newFakeRepo()
	clk := clock.System{}
	mod := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}}
	if err := mod.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	repo.targets["t1"] = dbackup.Target{ID: "t1", Enabled: true}
	repo.policies["p1"] = dbackup.Policy{
		ID: "p1", TargetID: "t1", Enabled: true, ScheduleExpr: "@daily", Timezone: "UTC",
	}

	for i := 0; i < 30; i++ {
		repo.mu.Lock()
		p := repo.policies["p1"]
		p.Enabled = true
		repo.policies["p1"] = p
		repo.mu.Unlock()
		mod.reconcileActivation(context.Background())

		repo.mu.Lock()
		p = repo.policies["p1"]
		p.Enabled = false
		repo.policies["p1"] = p
		repo.mu.Unlock()
		mod.reconcileActivation(context.Background())
	}
	// End with enabled=true and assert loop is alive.
	repo.mu.Lock()
	p := repo.policies["p1"]
	p.Enabled = true
	repo.policies["p1"] = p
	repo.mu.Unlock()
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
	repo := newFakeRepo()
	repo.failInsertSnap = true
	repo.recKey = &dbackup.RecoveryKey{ID: "rk1", Fingerprint: strings.Repeat("f", 64), PubX25519: bytes.Repeat([]byte{0x22}, 32), Active: true}
	blob := newMemBlobStore()
	clk := clock.System{}
	mod := &Module{
		Store:      repo,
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
	repo.targets[tg.ID] = tg
	repo.policies[pol.ID] = pol
	run := dbackup.Run{ID: "run-1", PolicyID: &pid, PolicyName: pol.Name, State: dbackup.RunPending, LeaseToken: "lease-1"}
	repo.runs[run.ID] = run
	repo.leases[pid] = dbackup.Lease{PolicyID: pid, RunID: run.ID, LeaseToken: run.LeaseToken, LeasedUntil: clk.Now().Unix() + 120}

	mod.executeHubBackup(context.Background(), pol, tg, run)

	blob.mu.Lock()
	remaining := len(blob.objs)
	deleted := len(blob.deleted)
	blob.mu.Unlock()
	if remaining != 0 || deleted < 2 {
		t.Fatalf("expected both .acbk and .manifest.json rolled back: remaining=%d deleted=%d", remaining, deleted)
	}
	gotRun := repo.runs[run.ID]
	if gotRun.State != dbackup.RunFailed || gotRun.ErrorCode != "commit_failed" {
		t.Fatalf("expected run failed with commit_failed, got %+v", gotRun)
	}
	if len(repo.leases) != 0 {
		t.Fatalf("expected lease released on commit failure, got %+v", repo.leases)
	}
}

// P1 #5: applyRetention logs structured retention_blocked when BlobStore returns ErrBlobLocked.
func TestApplyRetentionLogsRetentionBlockedOnErrBlobLocked(t *testing.T) {
	repo := newFakeRepo()
	blob := newMemBlobStore()
	blob.deleteErr = port.ErrBlobLocked
	clk := &fakeClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
	mod := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, Codec: fakeCodec{}}

	pol := dbackup.Policy{
		ID: "pol-1", Name: "hub-self", Timezone: "UTC",
		RetentionJSON: `{"keep_last":1,"hourly":0,"daily":0,"weekly":0,"monthly":0,"yearly":0,"max_age_days":0,"min_keep":1}`,
	}
	tg := dbackup.Target{ID: "tg-1"}
	repo.snapshots["s-new"] = dbackup.Snapshot{ID: "s-new", PolicyID: pol.ID, TargetID: tg.ID, ObjectKey: "k-new", CreatedAt: clk.Now().Add(-1 * time.Hour).Unix()}
	repo.snapshots["s-old"] = dbackup.Snapshot{ID: "s-old", PolicyID: pol.ID, TargetID: tg.ID, ObjectKey: "k-old", CreatedAt: clk.Now().Add(-48 * time.Hour).Unix()}

	var logBuf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logBuf, nil)))
	defer slog.SetDefault(prev)

	mod.applyRetention(context.Background(), pol, tg, blob, "hub", "inst-1")

	if !strings.Contains(logBuf.String(), `"event":"retention_blocked"`) {
		t.Fatalf("expected structured retention_blocked log, got: %s", logBuf.String())
	}
	if repo.snapshots["s-old"].DeletedAt != nil {
		t.Fatal("locked snapshot must not be marked deleted in DB")
	}
}

// P1 #10: pendingKeys TTL expiry (15m) and capacity cap (16).
func TestPendingRecoveryKeysTTLExpiryAndCapacityEviction(t *testing.T) {
	repo := newFakeRepo()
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
	repo := newFakeRepo()
	clk := &fakeClock{now: time.Unix(20000, 0)}
	mod := &Module{Store: repo, Sealer: fakeSealer{}, Clock: clk, IDs: ids.Random{Clock: clk}}

	probedAt := int64(19999)
	repo.targets["t1"] = dbackup.Target{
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
	}
	repo.targets["t2"] = dbackup.Target{
		ID: "t2", Name: "fs-2", Kind: dbackup.TargetFilesystem,
		ConfigJSON:        `{"path":"/tmp/b2","prefix":""}`,
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
		ProbeState:        dbackup.ProbePassed,
	}

	// Invalid S3 secret on replace must be rejected.
	if _, err := mod.targetUpdate(module.TypedCall[api.BackupTargetUpdateParams]{Call: &module.Call{
		Ctx: context.Background(),
	},
		Params: &api.BackupTargetUpdateParams{
			ID: "t1", Name: "s3-1", Config: json.RawMessage(repo.targets["t1"].ConfigJSON),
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
	repo.policies["p1"] = dbackup.Policy{
		ID: "p1", Name: "hub-p", SourceKind: dbackup.SourceHubControl, SourceSpecJSON: `{}`,
		TargetID: "t1", ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON:    `{"keep_last":3,"hourly":0,"daily":0,"weekly":0,"monthly":0,"yearly":0,"max_age_days":0,"min_keep":1}`,
		RestoreDrillDays: 30, FailureAlertThreshold: 3, Enabled: false,
		ChainHeadSHA256: strings.Repeat("e", 64),
	}
	enFalse, drill, thresh := false, 30, 3
	if _, err := mod.policyUpdate(module.TypedCall[api.BackupPolicyUpdateParams]{Call: &module.Call{
		Ctx: context.Background(),
	}, Params: &api.BackupPolicyUpdateParams{
			ID: "p1", Name: "hub-p", SourceSpec: json.RawMessage(`{}`), TargetID: "t2",
			ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: "skip",
			Retention:        json.RawMessage(repo.policies["p1"].RetentionJSON),
			RestoreDrillDays: &drill, FailureAlertThreshold: &thresh, Enabled: &enFalse,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if repo.policies["p1"].ChainHeadSHA256 != "" {
		t.Fatalf("expected ChainHeadSHA256 reset on target switch, got %q", repo.policies["p1"].ChainHeadSHA256)
	}
}
