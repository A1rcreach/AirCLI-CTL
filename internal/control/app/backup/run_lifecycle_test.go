package backup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// P1 #2: Fast restart (< 120s) unconditionally reaps active leases, and tickScheduled reaps expired leases.
func TestFastRestartReapsActiveLeaseAndTickReapsExpiredLease(t *testing.T) {
	t.Parallel()
	repo := backupkit.NewSQLiteStore(t)
	clk := hostfake.NewClock(time.Unix(1000, 0))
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
	t.Parallel()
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

	// Stress trackInflightStart concurrently with Stop() using deterministic barriers.
	const workers = 16
	started := make(chan struct{}, workers)
	release := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, cancel := context.WithCancel(context.Background())
			defer cancel()
			id := "r-" + string(rune('a'+n))
			if mod.trackInflightStart(id, cancel) {
				started <- struct{}{}
				<-release
				mod.trackInflightEnd(id)
			}
		}(i)
	}
	// Wait for at least one worker to enter inflight before stopping, then release all.
	<-started
	doneStop := make(chan struct{})
	go func() {
		mod.Stop()
		close(doneStop)
	}()
	close(release)
	<-doneStop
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
	t.Parallel()
	repo := backupkit.NewSQLiteStore(t)
	failStore := &failInsertSnapStore{SQLiteStore: repo}
	repo.MustInsertRecoveryKey(t, dbackup.RecoveryKey{ID: "rk1", Fingerprint: strings.Repeat("f", 64), PubX25519: bytes.Repeat([]byte{0x22}, 32), Active: true})
	blob := newMemBlobStore()
	clk := clock.System{}
	mod := &Module{
		Store:      failStore,
		Sealer:     &hostfake.Sealer{},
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

func TestStopConvergesBoundedWhenBlobDeleteHangs(t *testing.T) {
	t.Parallel()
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

func TestHubTempDirFailsFastWhenUnconfigured(t *testing.T) {
	t.Parallel()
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

func TestStartPolicyVerifyAsyncShutdownCancelsRunAndReleasesLease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Unix(1766700000, 0))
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

// P1-2: Stop() lands between beginInflight and registerCancel. The late
// registration must cancel the run immediately, and Stop must not block in
// waitInflight.
func TestStopBetweenBeginInflightAndRegisterCancel(t *testing.T) {
	t.Parallel()
	m := &Module{Store: backupkit.NewSQLiteStore(t)}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	m.Observer = observerFunc(func(string) {
		close(entered)
		<-release
	})

	// Detached parent (as verify did via WithoutCancel): only the registered
	// cancel can stop this run, so baseCancel cannot mask a missed registration.
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tracked := make(chan bool, 1)
	go func() {
		ok := m.trackInflightStart("race-run", cancel)
		if ok {
			// Simulate the run goroutine exiting once its context is cancelled.
			go func() {
				<-runCtx.Done()
				m.trackInflightEnd("race-run")
			}()
		}
		tracked <- ok
	}()
	waitClosed(t, entered, "trackInflightStart to pass beginInflight")

	stopDone := make(chan struct{})
	go func() {
		m.Stop()
		close(stopDone)
	}()
	// Stop has cancelled baseCtx and run cancelAll before we let registration proceed.
	waitSpokesStopped(t, m)
	close(release)

	select {
	case ok := <-tracked:
		if !ok {
			t.Fatal("trackInflightStart should succeed: beginInflight ran before Stop")
		}
	case <-time.After(stage3Wait):
		t.Fatal("trackInflightStart did not return")
	}
	if runCtx.Err() == nil {
		t.Fatal("run registered after cancelAll was not cancelled")
	}
	waitClosed(t, stopDone, "Stop() to return (waitInflight must not block)")

	m.spokes.mu.Lock()
	n := len(m.spokes.runCancels)
	m.spokes.mu.Unlock()
	if n != 0 {
		t.Fatalf("late registration stored %d cancel(s) after Stop", n)
	}
}

// P1-2: Stop() before Start() closes the registry as well; a run tracked in
// that state is rejected by beginInflight, and the caller cancels it.
func TestStopBeforeStartRejectsTracking(t *testing.T) {
	t.Parallel()
	m := &Module{Store: backupkit.NewSQLiteStore(t)}
	m.Stop()
	_, cancel := context.WithCancel(context.Background())
	if m.trackInflightStart("pre-start", cancel) {
		t.Fatal("expected trackInflightStart to reject after Stop before Start")
	}
	cancel()
	m.spokes.mu.Lock()
	stopped := m.spokes.stopped
	m.spokes.mu.Unlock()
	if !stopped {
		t.Fatal("Stop before Start must close the spoke registry")
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	ctx2, cancel2 := context.WithCancel(m.sched.baseContext())
	defer cancel2()
	if !m.trackInflightStart("post-restart", cancel2) {
		t.Fatal("Start after Stop must reopen tracking")
	}
	if ctx2.Err() != nil {
		t.Fatal("run registered after restart was cancelled spuriously")
	}
	m.trackInflightEnd("post-restart")
}

// P1-2: after Stop(), a new Start() lets new runs register their cancel
// normally; they are not killed by the previous lifecycle's stopped flag, and
// the next Stop() still cancels them.
func TestRestartRegistersCancelsWithoutSpuriousCancel(t *testing.T) {
	t.Parallel()
	m := &Module{Store: backupkit.NewSQLiteStore(t)}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	m.Stop()
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	runCtx, cancel := context.WithCancel(m.sched.baseContext())
	defer cancel()
	if !m.trackInflightStart("restart-run", cancel) {
		t.Fatal("trackInflightStart rejected after restart")
	}
	if runCtx.Err() != nil {
		t.Fatal("run cancelled spuriously after restart")
	}
	m.spokes.mu.Lock()
	_, registered := m.spokes.runCancels["restart-run"]
	m.spokes.mu.Unlock()
	if !registered {
		t.Fatal("cancel not registered after restart")
	}

	done := make(chan struct{})
	go func() {
		<-runCtx.Done()
		m.trackInflightEnd("restart-run")
	}()
	go func() {
		m.Stop()
		close(done)
	}()
	waitClosed(t, done, "second Stop() to return")
	if runCtx.Err() == nil {
		t.Fatal("second Stop() did not cancel the restarted run")
	}
}

// P1-2: the verify run context derives from the module lifecycle context, so
// Module.Stop() cancels it and the verify goroutine (and Stop) converge.
func TestVerifyRunContextCancelledByStop(t *testing.T) {
	t.Parallel()
	clk := hostfake.NewClock(time.Unix(1766700000, 0))
	repo := backupkit.NewSQLiteStore(t)
	tg := dbackup.Target{ID: "tg-1", Name: "t1", Enabled: true}
	pol := dbackup.Policy{ID: "p-1", Name: "pol", TargetID: "tg-1", Enabled: true}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	gate := &gateReadStore{UnitOfWork: repo, entered: make(chan context.Context, 1)}
	m := &Module{Store: gate, Clock: clk, IDs: ids.Random{Clock: clk}}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	// The request context is cancelled right after launch: the verify run must
	// not inherit request cancellation.
	reqCtx, reqCancel := context.WithCancel(context.Background())
	if _, err := m.startPolicyVerifyAsync(reqCtx, pol, tg, nil); err != nil {
		t.Fatal(err)
	}
	reqCancel()

	var runCtx context.Context
	select {
	case runCtx = <-gate.entered:
	case <-time.After(stage3Wait):
		t.Fatal("verify run never reached Store.Read")
	}
	if runCtx.Err() != nil {
		t.Fatal("verify run context inherited request cancellation")
	}

	// Cancel only the lifecycle base context (the first thing Stop does),
	// without touching registered run cancels: this proves the verify runCtx
	// is a child of baseContext() rather than detached via WithoutCancel.
	m.sched.mu.Lock()
	baseCancel := m.sched.baseCancel
	m.sched.mu.Unlock()
	baseCancel()
	select {
	case <-runCtx.Done():
	case <-time.After(stage3Wait):
		t.Fatal("verify run context is detached from the module baseContext()")
	}

	stopDone := make(chan struct{})
	go func() {
		m.Stop()
		close(stopDone)
	}()
	waitClosed(t, stopDone, "Stop() to return while verify is in flight")
	if runCtx.Err() == nil {
		t.Fatal("verify run context not cancelled by Module.Stop()")
	}
}
