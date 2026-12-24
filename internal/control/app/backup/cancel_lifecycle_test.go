package backup

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/ctlstore"
)

type sqliteBackupView struct{ store port.Store }

func (v sqliteBackupView) Read(ctx context.Context, fn func(port.BackupRepo) error) error {
	return v.store.Read(ctx, func(tx port.Tx) error { return fn(tx) })
}

func (v sqliteBackupView) Write(ctx context.Context, fn func(port.BackupRepo) error) error {
	return v.store.Write(ctx, func(tx port.Tx) error { return fn(tx) })
}

func newRealSQLiteBackupModule(t *testing.T) (*Module, sqliteBackupView, *fakeClock) {
	t.Helper()
	db := ctlstore.New(t, "test")
	store := sqliteBackupView{store: db}
	clk := &fakeClock{now: time.Unix(1766700000, 0)}
	m := &Module{
		Store:   store,
		Clock:   clk,
		IDs:     ids.Random{Clock: clk},
		TempDir: t.TempDir(),
	}
	return m, store, clk
}

func waitRunTerminal(t *testing.T, store port.UnitOfWork[port.BackupRepo], runID string) dbackup.Run {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var run dbackup.Run
		var ok bool
		if err := store.Read(context.Background(), func(r port.BackupRepo) error {
			var err error
			run, ok, err = r.GetBackupRun(runID)
			return err
		}); err != nil {
			t.Fatalf("GetBackupRun(%s): %v", runID, err)
		}
		if ok && (run.State == dbackup.RunSucceeded || run.State == dbackup.RunFailed || run.State == dbackup.RunCancelled || run.State == dbackup.RunInterrupted || run.State == dbackup.RunSkipped) {
			return run
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for run %s to reach terminal state (last=%q)", runID, run.State)
		}
		runtime.Gosched()
	}
}

func assertGoroutinesConverge(t *testing.T, baseline int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if runtime.NumGoroutine() <= baseline {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine leak: baseline=%d current=%d", baseline, runtime.NumGoroutine())
		}
		runtime.Gosched()
	}
}

func seedTargetAndPolicy(t *testing.T, store port.UnitOfWork[port.BackupRepo], tg dbackup.Target, pol dbackup.Policy) {
	t.Helper()
	if err := store.Write(context.Background(), func(r port.BackupRepo) error {
		if err := r.InsertBackupTarget(tg); err != nil {
			return err
		}
		return r.InsertBackupPolicy(pol)
	}); err != nil {
		t.Fatalf("seed target/policy: %v", err)
	}
}

// Deterministic concurrency proof: run.cancel lands AFTER InsertBackupRun(pending)
// and beginInflight, but BEFORE registerCancel. spokes.cancelRun misses the map;
// reconcileCancelRequested observes cancel_requested=1 in SQLite and immediately
// cancels the run so Hub backup converges to cancelled and releases its lease.
func TestCancelRequestedBeforeRegisterCancelConvergesHubRun(t *testing.T) {
	m, store, _ := newRealSQLiteBackupModule(t)
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	baseG := runtime.NumGoroutine()

	tg := dbackup.Target{
		ID: "tg-hub", Name: "hub-fs", Kind: dbackup.TargetFilesystem,
		ConfigJSON: `{"path":"${t.TempDir()}"}`, TransferMode: dbackup.TransferHubRelay,
		NetworkScope: dbackup.NetworkPublic, ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`, Enabled: true, ProbeState: dbackup.ProbePassed,
		CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
	}
	tg.ConfigJSON = `{"path":"` + t.TempDir() + `"}`
	pol := dbackup.Policy{
		ID: "pol-hub", Name: "hub-pol", SourceKind: dbackup.SourceHubControl,
		SourceSpecJSON: `{}`, TargetID: tg.ID, ScheduleExpr: "@daily", Timezone: "UTC",
		MisfirePolicy: dbackup.MisfireSkip, RetentionJSON: `{"keep_last":1,"min_keep":1}`,
		RestoreDrillDays: 30, FailureAlertThreshold: 3, Enabled: false,
		CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
	}
	seedTargetAndPolicy(t, store, tg, pol)

	entered := make(chan string, 1)
	release := make(chan struct{})
	m.Observer = observerFunc(func(runID string) {
		entered <- runID
		<-release
	})

	startErr := make(chan error, 1)
	go func() {
		_, err := m.startPolicyRunAsync(context.Background(), pol, tg, dbackup.TriggerManual, nil)
		startErr <- err
	}()

	var runID string
	select {
	case runID = <-entered:
	case <-time.After(stage3Wait):
		t.Fatal("startPolicyRunAsync never reached AfterBeginInflight")
	}

	// Cancel arrives before registerCancel: SQLite records cancel_requested=1,
	// while spokes.cancelRun finds no entry yet.
	if _, err := m.runCancel(module.TypedCall[api.BackupIDParams]{
		Call:   &module.Call{Ctx: context.Background()},
		Params: &api.BackupIDParams{ID: runID},
	}); err != nil {
		t.Fatalf("runCancel: %v", err)
	}

	close(release)
	if err := <-startErr; err != nil {
		t.Fatalf("startPolicyRunAsync: %v", err)
	}

	run := waitRunTerminal(t, store, runID)
	if run.State != dbackup.RunCancelled {
		t.Fatalf("expected Hub run to converge to cancelled, got state=%q code=%q detail=%q", run.State, run.ErrorCode, run.ErrorDetail)
	}
	if !run.CancelRequested {
		t.Fatal("expected cancel_requested=true persisted on run")
	}

	// Lease must be released so a subsequent lease acquisition succeeds.
	if err := store.Write(context.Background(), func(r port.BackupRepo) error {
		pid := pol.ID
		if err := r.InsertBackupRun(dbackup.Run{
			ID: "next-run", PolicyID: &pid, PolicyName: pol.Name,
			TriggerKind: dbackup.TriggerManual, State: dbackup.RunPending, LeaseToken: "next-tok", CreatedAt: 200,
		}); err != nil {
			return err
		}
		ok, err := r.AcquireBackupLease(dbackup.Lease{
			PolicyID: pol.ID, RunID: "next-run", LeaseToken: "next-tok", LeasedUntil: 9999999999,
		})
		if err != nil {
			return err
		}
		if !ok {
			t.Fatal("expected policy lease to be released after cancelled run")
		}
		return r.ReleaseBackupLease(pol.ID, "next-tok")
	}); err != nil {
		t.Fatal(err)
	}

	m.Stop()
	assertGoroutinesConverge(t, baseG)
}

// Same deterministic pending->registerCancel window for Spoke runs:
// cancelled before registerCancel => never dispatched via PendingBackupWork,
// converges to cancelled, lease released.
func TestCancelRequestedBeforeRegisterCancelConvergesSpokeRun(t *testing.T) {
	m, store, _ := newRealSQLiteBackupModule(t)
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	baseG := runtime.NumGoroutine()

	nodeID := "node-1"
	if err := store.store.Write(context.Background(), func(tx port.Tx) error {
		return tx.NodePut(dn.Node{ID: nodeID, Name: nodeID, Status: dn.StatusOnline, CertFP: "fp-1", PublicKey: "pk-1"})
	}); err != nil {
		t.Fatal(err)
	}
	tg := dbackup.Target{
		ID: "tg-spoke", Name: "spoke-fs", Kind: dbackup.TargetFilesystem,
		ConfigJSON: `{"path":"` + t.TempDir() + `"}`, TransferMode: dbackup.TransferHubRelay,
		NetworkScope: dbackup.NetworkPublic, ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`, Enabled: true, ProbeState: dbackup.ProbePassed,
		TargetKeySealed: []byte("sealed-target-key"),
		CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
	}
	pol := dbackup.Policy{
		ID: "pol-spoke", Name: "spoke-pol", SourceKind: dbackup.SourceHostPaths,
		NodeID: &nodeID, SourceSpecJSON: `{"paths":["/etc"]}`, TargetID: tg.ID,
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, RestoreDrillDays: 30,
		FailureAlertThreshold: 3, Enabled: false,
		CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
	}
	seedTargetAndPolicy(t, store, tg, pol)

	entered := make(chan string, 1)
	release := make(chan struct{})
	m.Observer = observerFunc(func(runID string) {
		entered <- runID
		<-release
	})

	startErr := make(chan error, 1)
	go func() {
		_, err := m.startPolicyRunAsync(context.Background(), pol, tg, dbackup.TriggerManual, nil)
		startErr <- err
	}()

	var runID string
	select {
	case runID = <-entered:
	case <-time.After(stage3Wait):
		t.Fatal("startSpokePolicyRunAsync never reached AfterBeginInflight")
	}

	if _, err := m.runCancel(module.TypedCall[api.BackupIDParams]{
		Call:   &module.Call{Ctx: context.Background()},
		Params: &api.BackupIDParams{ID: runID},
	}); err != nil {
		t.Fatalf("runCancel: %v", err)
	}

	close(release)
	if err := <-startErr; err != nil {
		t.Fatalf("startSpokePolicyRunAsync: %v", err)
	}

	run := waitRunTerminal(t, store, runID)
	if run.State != dbackup.RunCancelled {
		t.Fatalf("expected Spoke run to converge to cancelled, got state=%q code=%q", run.State, run.ErrorCode)
	}

	pending, err := m.PendingBackupWork(context.Background(), nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("cancelled Spoke run must not be dispatched, got %d pending items", len(pending))
	}

	m.Stop()
	assertGoroutinesConverge(t, baseG)
}

// Same deterministic window for periodic verify runs: converges to cancelled (not failed).
func TestCancelRequestedBeforeRegisterCancelConvergesVerifyRun(t *testing.T) {
	m, store, _ := newRealSQLiteBackupModule(t)
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	baseG := runtime.NumGoroutine()

	tg := dbackup.Target{
		ID: "tg-ver", Name: "ver-fs", Kind: dbackup.TargetFilesystem,
		ConfigJSON: `{"path":"` + t.TempDir() + `"}`, TransferMode: dbackup.TransferHubRelay,
		NetworkScope: dbackup.NetworkPublic, ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`, Enabled: true, ProbeState: dbackup.ProbePassed,
		CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
	}
	pol := dbackup.Policy{
		ID: "pol-ver", Name: "ver-pol", SourceKind: dbackup.SourceHubControl,
		SourceSpecJSON: `{}`, TargetID: tg.ID, ScheduleExpr: "@daily", Timezone: "UTC",
		MisfirePolicy: dbackup.MisfireSkip, RetentionJSON: `{"keep_last":1,"min_keep":1}`,
		RestoreDrillDays: 30, FailureAlertThreshold: 3, Enabled: false,
		CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
	}
	seedTargetAndPolicy(t, store, tg, pol)

	entered := make(chan string, 1)
	release := make(chan struct{})
	m.Observer = observerFunc(func(runID string) {
		entered <- runID
		<-release
	})

	startErr := make(chan error, 1)
	go func() {
		_, err := m.startPolicyVerifyAsync(context.Background(), pol, tg, nil)
		startErr <- err
	}()

	var runID string
	select {
	case runID = <-entered:
	case <-time.After(stage3Wait):
		t.Fatal("startPolicyVerifyAsync never reached AfterBeginInflight")
	}

	if _, err := m.runCancel(module.TypedCall[api.BackupIDParams]{
		Call:   &module.Call{Ctx: context.Background()},
		Params: &api.BackupIDParams{ID: runID},
	}); err != nil {
		t.Fatalf("runCancel: %v", err)
	}

	close(release)
	if err := <-startErr; err != nil {
		t.Fatalf("startPolicyVerifyAsync: %v", err)
	}

	run := waitRunTerminal(t, store, runID)
	if run.State != dbackup.RunCancelled {
		t.Fatalf("expected verify run to converge to cancelled, got state=%q code=%q detail=%q", run.State, run.ErrorCode, run.ErrorDetail)
	}

	m.Stop()
	assertGoroutinesConverge(t, baseG)
}

func TestRunCancelTerminalStateReturnsConflict(t *testing.T) {
	m, store, _ := newRealSQLiteBackupModule(t)
	tg := dbackup.Target{
		ID: "tg-term", Name: "term-fs", Kind: dbackup.TargetFilesystem,
		ConfigJSON: `{"path":"` + t.TempDir() + `"}`, TransferMode: dbackup.TransferHubRelay,
		NetworkScope: dbackup.NetworkPublic, ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`, Enabled: true, ProbeState: dbackup.ProbePassed,
		CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
	}
	pol := dbackup.Policy{
		ID: "pol-term", Name: "term-pol", SourceKind: dbackup.SourceHubControl,
		SourceSpecJSON: `{}`, TargetID: tg.ID, ScheduleExpr: "@daily", Timezone: "UTC",
		MisfirePolicy: dbackup.MisfireSkip, RetentionJSON: `{"keep_last":1,"min_keep":1}`,
		RestoreDrillDays: 30, FailureAlertThreshold: 3, Enabled: false,
		CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
	}
	seedTargetAndPolicy(t, store, tg, pol)

	for _, tc := range []struct {
		id    string
		state dbackup.RunState
	}{
		{"r-ok", dbackup.RunSucceeded},
		{"r-fail", dbackup.RunFailed},
		{"r-can", dbackup.RunCancelled},
		{"r-int", dbackup.RunInterrupted},
	} {
		pid := pol.ID
		fin := int64(200)
		if err := store.Write(context.Background(), func(r port.BackupRepo) error {
			return r.InsertBackupRun(dbackup.Run{
				ID: tc.id, PolicyID: &pid, PolicyName: pol.Name,
				TriggerKind: dbackup.TriggerManual, State: tc.state,
				FinishedAt: &fin, CreatedAt: 100,
			})
		}); err != nil {
			t.Fatal(err)
		}
		_, err := m.runCancel(module.TypedCall[api.BackupIDParams]{
			Call:   &module.Call{Ctx: context.Background()},
			Params: &api.BackupIDParams{ID: tc.id},
		})
		if fault.KindOf(err) != fault.Conflict {
			t.Fatalf("runCancel(%s, state=%s) = %v, want fault.Conflict", tc.id, tc.state, err)
		}
	}
}

func TestStartRecoveryHonorsCancelRequested(t *testing.T) {
	m, store, _ := newRealSQLiteBackupModule(t)
	nodeID := "node-rec"
	if err := store.store.Write(context.Background(), func(tx port.Tx) error {
		return tx.NodePut(dn.Node{ID: nodeID, Name: nodeID, Status: dn.StatusOnline, CertFP: "fp-rec", PublicKey: "pk-rec"})
	}); err != nil {
		t.Fatal(err)
	}
	p1, p2 := "pol-rec-1", "pol-rec-2"
	if err := store.Write(context.Background(), func(r port.BackupRepo) error {
		for _, tid := range []string{"tg-rec-1", "tg-rec-2"} {
			if err := r.InsertBackupTarget(dbackup.Target{
				ID: tid, Name: tid, Kind: dbackup.TargetFilesystem,
				ConfigJSON: `{"path":"` + t.TempDir() + `"}`, TransferMode: dbackup.TransferHubRelay,
				NetworkScope: dbackup.NetworkPublic, ConditionalCreate: dbackup.ConditionalRequired,
				RetentionLockJSON: `{"mode":"none"}`, Enabled: true, ProbeState: dbackup.ProbePassed,
				CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
			}); err != nil {
				return err
			}
		}
		for i, pid := range []string{p1, p2} {
			tid := []string{"tg-rec-1", "tg-rec-2"}[i]
			pol := dbackup.Policy{
				ID: pid, Name: pid, SourceKind: dbackup.SourceHubControl,
				SourceSpecJSON: `{}`, TargetID: tid, ScheduleExpr: "@daily", Timezone: "UTC",
				MisfirePolicy: dbackup.MisfireSkip, RetentionJSON: `{"keep_last":1,"min_keep":1}`,
				RestoreDrillDays: 30, FailureAlertThreshold: 3, Enabled: false,
				CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
			}
			if i == 1 {
				pol.SourceKind = dbackup.SourceHostPaths
				pol.NodeID = &nodeID
				pol.SourceSpecJSON = `{"paths":["/etc"]}`
			}
			if err := r.InsertBackupPolicy(pol); err != nil {
				return err
			}
		}
		if err := r.InsertBackupRun(dbackup.Run{
			ID: "r-was-cancelling", PolicyID: &p1, PolicyName: p1,
			TriggerKind: dbackup.TriggerManual, State: dbackup.RunRunning, LeaseToken: "t1", CreatedAt: 100,
		}); err != nil {
			return err
		}
		if _, err := r.RequestBackupRunCancel("r-was-cancelling"); err != nil {
			return err
		}
		return r.InsertBackupRun(dbackup.Run{
			ID: "r-was-running", PolicyID: &p2, PolicyName: p2,
			TriggerKind: dbackup.TriggerManual, State: dbackup.RunRunning, LeaseToken: "t2", CreatedAt: 100,
		})
	}); err != nil {
		t.Fatal(err)
	}

	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()

	if err := store.Read(context.Background(), func(r port.BackupRepo) error {
		rc, ok, err := r.GetBackupRun("r-was-cancelling")
		if err != nil || !ok {
			t.Fatalf("get r-was-cancelling: ok=%v err=%v", ok, err)
		}
		if rc.State != dbackup.RunCancelled {
			t.Fatalf("expected r-was-cancelling -> cancelled, got %q", rc.State)
		}
		rn, ok, err := r.GetBackupRun("r-was-running")
		if err != nil || !ok {
			t.Fatalf("get r-was-running: ok=%v err=%v", ok, err)
		}
		if rn.State != dbackup.RunInterrupted {
			t.Fatalf("expected r-was-running -> interrupted, got %q", rn.State)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
