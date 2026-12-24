package backup

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
)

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

// P1-2: Stop() lands between beginInflight and registerCancel. The late
// registration must cancel the run immediately, and Stop must not block in
// waitInflight.
func TestStage3StopBetweenBeginInflightAndRegisterCancel(t *testing.T) {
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
func TestStage3StopBeforeStartRejectsTracking(t *testing.T) {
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
func TestStage3RestartRegistersCancelsWithoutSpuriousCancel(t *testing.T) {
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

// P1-2: the verify run context derives from the module lifecycle context, so
// Module.Stop() cancels it and the verify goroutine (and Stop) converge.
func TestStage3VerifyRunContextCancelledByStop(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1766700000, 0)}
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
