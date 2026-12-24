package backup

import (
	"context"
	"errors"
	"io"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
)

func TestSnapshotDrillReportRejectsIllegalPredecessor(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	repo := backupkit.NewSQLiteStore(t)
	repo.MustInsertTarget(t, dbackup.Target{ID: "tg-1", Name: "t1", Enabled: true})
	pol := dbackup.Policy{ID: "pol-1", Name: "p1", TargetID: "tg-1"}
	repo.MustInsertPolicy(t, pol)
	repo.MustInsertSnapshot(t, dbackup.Snapshot{ID: "s-unv", PolicyID: "pol-1", TargetID: "tg-1", VerifyState: dbackup.VerifyUnverified})
	repo.MustInsertSnapshot(t, dbackup.Snapshot{ID: "s-fail", PolicyID: "pol-1", TargetID: "tg-1", VerifyState: dbackup.VerifyFailed})
	repo.MustInsertSnapshot(t, dbackup.Snapshot{ID: "s-int", PolicyID: "pol-1", TargetID: "tg-1", VerifyState: dbackup.VerifyIntegrity})

	m := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}}

	for _, id := range []string{"s-unv", "s-fail"} {
		_, err := m.snapshotDrillReport(module.TypedCall[api.BackupSnapshotDrillReportParams]{Call: &module.Call{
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
	if _, err := m.snapshotDrillReport(module.TypedCall[api.BackupSnapshotDrillReportParams]{Call: &module.Call{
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
func (s *slowDeleteBlobStore) Probe(_ context.Context) (port.ProbeReport, error) {
	return port.ProbeReport{Reachable: true}, nil
}

func TestStopConvergesBoundedWhenBlobDeleteHangs(t *testing.T) {
	origBlobTimeout := blobCleanupTimeout
	blobCleanupTimeout = 80 * time.Millisecond
	t.Cleanup(func() { blobCleanupTimeout = origBlobTimeout })

	store := &slowDeleteBlobStore{
		deleteStarted: make(chan struct{}, 1),
		deleteEnded:   make(chan error, 1),
	}
	m := &Module{}
	ctx, cancel := context.WithCancel(context.Background())
	if !m.trackInflightStart("run-hang", cancel) {
		t.Fatal("trackInflightStart failed")
	}
	go func() {
		defer m.trackInflightEnd("run-hang")
		<-ctx.Done()
		_ = m.deleteBlobBounded(store, "orphan.acbk")
	}()

	start := time.Now()
	m.Stop()
	elapsed := time.Since(start)

	if elapsed > 1500*time.Millisecond {
		t.Fatalf("Stop() took %v, expected bounded convergence near %v", elapsed, blobCleanupTimeout)
	}
	select {
	case err := <-store.deleteEnded:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("delete ctx err = %v, want DeadlineExceeded", err)
		}
	default:
		t.Fatal("expected bounded delete to terminate with DeadlineExceeded")
	}
}

type failingHostStreamer struct{ err error }

func (f failingHostStreamer) StreamBackup(_ context.Context, _ port.HostBackupStreamRequest) (io.ReadCloser, error) {
	return nil, f.err
}
func (f failingHostStreamer) StreamRestore(_ context.Context, _ port.HostRestoreStreamRequest, _ io.Reader) (string, error) {
	return "", f.err
}

func TestRunLocalServiceBackupRedactsErrorDetail(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	repo := backupkit.NewSQLiteStore(t)
	tg := relayTarget("tg-s3")
	tg.TargetKeySealed = []byte("sealed:tkey")
	pol := dbackup.Policy{
		ID: "pol-local", Name: "local-svc", SourceKind: dbackup.SourceServiceDocker,
		TargetID: tg.ID, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	m := &Module{
		Store:      repo,
		Clock:      clk,
		IDs:        ids.Random{Clock: clk},
		Sealer:     fakeSealer{},
		Blobs:      fakeBlobFactory{store: newMemBlobStore()},
		Codec:      fakeCodec{},
		HostStream: failingHostStreamer{err: errors.New("token=secret-xyz-123\nsecond-line")},
	}
	_, err := m.runLocalServiceBackup(ctx, pol, tg, "inst-test", dbackup.SourceSpec{ServiceName: "nginx"})
	if err == nil {
		t.Fatal("expected runLocalServiceBackup to fail")
	}
	runs := repo.ListRuns(t, pol.ID)
	if len(runs) != 1 {
		t.Fatalf("expected 1 run row, got %d", len(runs))
	}
	for _, r := range runs {
		if r.State != dbackup.RunFailed {
			t.Fatalf("run.State = %s, want failed", r.State)
		}
		if strings.Contains(r.ErrorDetail, "secret-xyz-123") || strings.Contains(r.ErrorDetail, "\n") {
			t.Fatalf("run.ErrorDetail leaked secret or newline: %q", r.ErrorDetail)
		}
	}
}

func TestHubTempDirFailsFastWhenUnconfigured(t *testing.T) {
	m := &Module{}
	if dir, err := m.hubTempDir(); err == nil || dir != "" {
		t.Fatalf("hubTempDir() = (%q, %v), want error and empty dir", dir, err)
	}
	wantDir := t.TempDir()
	m.TempDir = wantDir
	if dir, err := m.hubTempDir(); err != nil || dir != wantDir {
		t.Fatalf("hubTempDir() = (%q, %v), want (%q, nil)", dir, err, wantDir)
	}
}
