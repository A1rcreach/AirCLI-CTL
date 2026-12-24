package backup

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/schedule"
)

type lifecycleState int

const (
	stateDormant lifecycleState = iota
	stateActive
	stateDraining
)

const (
	maxSleepSegment = 1 * time.Minute
	leaseDuration   = 120 * time.Second
	leaseRenewEvery = 30 * time.Second
)

// spokeWorkHardTimeout caps how long Hub will renew a Spoke run's lease without
// completion. Package-level so tests can shorten it.
var spokeWorkHardTimeout = 30 * time.Minute

// schedulerState owns the Dormant/Active/Draining lifecycle, background loop
// coordination, inflight counter, and periodic GC timestamp.
// Never acquired while holding spokeRegistry.mu or pendingKeyStore.mu.
type schedulerState struct {
	mu           sync.Mutex
	stopped      bool
	lcState      lifecycleState
	enabledCount int
	inflight     int
	loopRunning  bool
	baseCtx      context.Context
	baseCancel   context.CancelFunc
	wakeCh       chan struct{}
	loopDone     chan struct{}
	lastGCAt     time.Time
	inflightWG   sync.WaitGroup
}

func (s *schedulerState) start(ctx context.Context, enabledCount int, runLoop func(context.Context, chan struct{})) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = false
	s.baseCtx, s.baseCancel = context.WithCancel(ctx)
	s.enabledCount = enabledCount
	if enabledCount > 0 {
		s.startLoopLocked(runLoop)
	}
}

func (s *schedulerState) stop() (context.CancelFunc, chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	return s.baseCancel, s.loopDone
}

func (s *schedulerState) waitInflight() {
	s.inflightWG.Wait()
}

func (s *schedulerState) baseContext() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.baseCtx != nil {
		return s.baseCtx
	}
	return context.Background()
}

func (s *schedulerState) activation() dbackup.ActivationState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lcState == stateDormant {
		return dbackup.ActivationDormant
	}
	return dbackup.ActivationActive
}

func (s *schedulerState) goroutineActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loopRunning
}

func (s *schedulerState) inflightCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inflight
}

func (s *schedulerState) reconcile(enabledCount int, runLoop func(context.Context, chan struct{})) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabledCount = enabledCount
	if s.stopped {
		return
	}
	switch {
	case s.enabledCount > 0:
		if !s.loopRunning {
			if s.baseCtx == nil {
				s.baseCtx, s.baseCancel = context.WithCancel(context.Background())
			}
			s.startLoopLocked(runLoop)
		} else {
			s.lcState = stateActive
			s.signalWakeLocked()
		}
	case s.enabledCount == 0:
		if s.loopRunning {
			s.lcState = stateDraining
			s.signalWakeLocked()
		} else if s.inflight == 0 {
			s.lcState = stateDormant
		}
	}
}

func (s *schedulerState) finishLoopLocked(done chan struct{}) {
	if s.loopDone == done {
		s.loopRunning = false
		if s.enabledCount == 0 && s.inflight == 0 {
			s.lcState = stateDormant
		}
	}
}

func (s *schedulerState) finishLoop(done chan struct{}) {
	s.mu.Lock()
	s.finishLoopLocked(done)
	s.mu.Unlock()
}

func (s *schedulerState) startLoopLocked(runLoop func(context.Context, chan struct{})) {
	if s.loopRunning || s.stopped {
		return
	}
	s.lcState = stateActive
	s.loopRunning = true
	s.wakeCh = make(chan struct{}, 1)
	done := make(chan struct{})
	s.loopDone = done
	loopCtx := s.baseCtx
	go func() {
		defer func() {
			s.finishLoop(done)
			close(done)
		}()
		runLoop(loopCtx, done)
	}()
}

func (s *schedulerState) signalWakeLocked() {
	if s.wakeCh == nil {
		return
	}
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *schedulerState) beginInflight() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return false
	}
	s.inflight++
	if s.lcState == stateDormant {
		s.lcState = stateActive
	}
	s.inflightWG.Add(1)
	return true
}

func (s *schedulerState) endInflight() {
	s.mu.Lock()
	s.inflight--
	if s.enabledCount == 0 && s.inflight == 0 && !s.loopRunning {
		s.lcState = stateDormant
	}
	s.signalWakeLocked()
	s.mu.Unlock()
	s.inflightWG.Done()
}

func (s *schedulerState) beforeTick(done chan struct{}) (stop bool, wakeCh chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || (s.lcState == stateDraining && s.enabledCount == 0 && s.inflight == 0) {
		s.finishLoopLocked(done)
		return true, nil
	}
	return false, s.wakeCh
}

func (s *schedulerState) afterTick(done chan struct{}) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || (s.enabledCount == 0 && s.inflight == 0) {
		s.finishLoopLocked(done)
		return true
	}
	return false
}

func (s *schedulerState) claimGC(now time.Time, interval time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.lastGCAt.IsZero() && now.Sub(s.lastGCAt) < interval {
		return false
	}
	s.lastGCAt = now
	return true
}

// Start inspects the database with a single lightweight query. If orphan runs
// exist from a prior crash, they are synchronously recovered to interrupted.
// When enabled_count == 0, the module remains Dormant with zero goroutines.
func (m *Module) Start(ctx context.Context) error {
	var st dbackup.StartupState
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		st, err = r.BackupStartupState()
		return err
	}); err != nil {
		return err
	}

	if st.HasOrphans {
		now := m.Clock.Now().Unix()
		if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
			_, err := r.RecoverAllInflightBackupRuns(now)
			return err
		}); err != nil {
			return err
		}
	}

	// Reopen the spoke cancel registry before the scheduler accepts work, so a
	// restart after Stop registers new runs normally. Doing it before
	// sched.start means a concurrent Stop can only leave the registry closed.
	m.spokes.markRunning()
	m.sched.start(ctx, st.EnabledCount, m.schedulerLoop)
	return nil
}

// Stop cancels any active scheduler goroutine and waits for it to exit.
func (m *Module) Stop() {
	cancel, done := m.sched.stop()
	if cancel != nil {
		cancel()
	}
	m.spokes.cancelAll()
	if done != nil {
		<-done
	}
	m.sched.waitInflight()
}

// Activation returns the current Dormant/Active state.
func (m *Module) Activation() dbackup.ActivationState {
	return m.sched.activation()
}

// GoroutineActive reports whether the background scheduler goroutine is running.
func (m *Module) GoroutineActive() bool {
	return m.sched.goroutineActive()
}

func (m *Module) inflightCount() int {
	return m.sched.inflightCount()
}

func (m *Module) reconcileActivation(ctx context.Context) {
	var st dbackup.StartupState
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		st, err = r.BackupStartupState()
		return err
	}); err != nil {
		return
	}
	m.sched.reconcile(st.EnabledCount, m.schedulerLoop)
}

// LifecycleObserver provides optional, zero-overhead coordination points for
// deterministic concurrency verification of inflight registration and
// cancellation reconciliation. Nil in production.
type LifecycleObserver interface {
	AfterBeginInflight(runID string)
}

func (m *Module) trackInflightStart(runID string, cancel context.CancelFunc) bool {
	if !m.sched.beginInflight() {
		return false
	}
	if m.Observer != nil {
		m.Observer.AfterBeginInflight(runID)
	}
	m.spokes.registerCancel(runID, cancel)
	m.reconcileCancelRequested(runID, cancel)
	return true
}

// reconcileCancelRequested closes the in-process race window between inserting
// a pending/running row in SQLite and registering its cancel func in spokes:
// runCancel writes cancel_requested=1 BEFORE calling spokes.cancelRun, while
// trackInflightStart calls spokes.registerCancel BEFORE reading cancel_requested.
// By store-load ordering, at least one side observes the other and cancels.
func (m *Module) reconcileCancelRequested(runID string, cancel context.CancelFunc) {
	if m.Store == nil || cancel == nil {
		return
	}
	var cancelRequested bool
	if err := m.readCleanup(func(r port.BackupRepo) error {
		run, ok, err := r.GetBackupRun(runID)
		if err != nil || !ok {
			return err
		}
		cancelRequested = run.CancelRequested
		return nil
	}); err != nil {
		slog.Warn("backup cancel reconciliation read failed",
			"event", "cancel_reconcile_read_failed",
			"run_id", runID,
			"error", redact.Line(err.Error()),
		)
		return
	}
	if cancelRequested {
		cancel()
	}
}

func (m *Module) trackInflightEnd(runID string) {
	m.spokes.deleteCancel(runID)
	m.sched.endInflight()
}

func (m *Module) schedulerLoop(ctx context.Context, done chan struct{}) {
	for {
		stop, wakeCh := m.sched.beforeTick(done)
		if stop {
			return
		}

		nextWake, err := m.tickScheduled(ctx)
		if err != nil && ctx.Err() != nil {
			m.sched.finishLoop(done)
			return
		}

		// Re-check draining after tick under the same lock that clears loopRunning.
		if m.sched.afterTick(done) {
			return
		}

		wait := maxSleepSegment
		if !nextWake.IsZero() {
			if d := nextWake.Sub(m.Clock.Now()); d < wait {
				wait = d
			}
			if wait < 50*time.Millisecond {
				wait = 50 * time.Millisecond
			}
		}

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			m.sched.finishLoop(done)
			return
		case <-wakeCh:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (m *Module) tickScheduled(ctx context.Context) (time.Time, error) {
	// Periodically reap expired leases (leased_until <= now) so stuck runs never wedge a policy.
	_ = m.Store.Write(ctx, func(r port.BackupRepo) error {
		_, err := r.RecoverOrphanBackupRuns(m.Clock.Now().Unix())
		return err
	})

	var policies []dbackup.Policy
	targets := map[string]dbackup.Target{}
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		policies, err = r.ListBackupPolicies()
		if err != nil {
			return err
		}
		tgs, err := r.ListBackupTargets()
		if err != nil {
			return err
		}
		for _, tg := range tgs {
			targets[tg.ID] = tg
		}
		return nil
	}); err != nil {
		return time.Time{}, err
	}

	now := m.Clock.Now()
	nowUnix := now.Unix()
	var earliest time.Time

	recordEarliest := func(ts int64) {
		t := time.Unix(ts, 0)
		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}

	for _, p := range policies {
		if !p.Enabled {
			continue
		}
		tg, ok := targets[p.TargetID]
		if !ok || !tg.Enabled {
			continue
		}

		// 1. Backup run schedule.
		nextRunPtr := p.NextRunAt
		if nextRunPtr == nil {
			nextAt, err := computeNext(p.ScheduleExpr, p.Timezone, now)
			if err == nil {
				nextRunPtr = &nextAt
				_ = m.Store.Write(ctx, func(r port.BackupRepo) error {
					return r.UpdateBackupPolicySchedule(p.ID, nextRunPtr, p.NextVerifyAt, nowUnix)
				})
				recordEarliest(nextAt)
			}
		} else if *nextRunPtr > nowUnix {
			recordEarliest(*nextRunPtr)
		} else {
			dueAt := *nextRunPtr
			nextFuture, err := computeNext(p.ScheduleExpr, p.Timezone, now)
			if err == nil {
				nextRunPtr = &nextFuture
				missed := nowUnix-dueAt > 60
				if missed && p.MisfirePolicy == dbackup.MisfireSkip {
					pid := p.ID
					sched := dueAt
					run := dbackup.Run{
						ID:           m.IDs.New(),
						PolicyID:     &pid,
						PolicyName:   p.Name,
						NodeID:       p.NodeID,
						TriggerKind:  dbackup.TriggerScheduled,
						ScheduledFor: &sched,
						State:        dbackup.RunSkipped,
						FinishedAt:   &nowUnix,
						ErrorCode:    "misfire_skipped",
						ErrorDetail:  "scheduled trigger missed and skipped per misfire_policy",
						CreatedAt:    nowUnix,
					}
					_ = m.Store.Write(ctx, func(r port.BackupRepo) error {
						_ = r.InsertBackupRun(run)
						return r.UpdateBackupPolicySchedule(p.ID, nextRunPtr, p.NextVerifyAt, nowUnix)
					})
					m.emitMisfireSkipped(ctx, p, tg)
					m.recordAudit(ctx, "backup-scheduler", "system", "backup.misfire.skipped", p.ID, "skipped", "misfire_skipped",
						formatAuditDetail("policy=%s scheduled_for=%d", p.Name, dueAt))
				} else {
					sched := dueAt
					_ = m.Store.Write(ctx, func(r port.BackupRepo) error {
						return r.UpdateBackupPolicySchedule(p.ID, nextRunPtr, p.NextVerifyAt, nowUnix)
					})
					_, _ = m.startPolicyRunAsync(ctx, p, tg, dbackup.TriggerScheduled, &sched)
				}
				recordEarliest(nextFuture)
			}
		}

		// 2. Periodic ciphertext integrity verification schedule.
		if p.VerifyScheduleExpr != nil && strings.TrimSpace(*p.VerifyScheduleExpr) != "" {
			if p.NextVerifyAt == nil {
				nv, err := computeNext(*p.VerifyScheduleExpr, p.Timezone, now)
				if err != nil {
					slog.Warn("backup verify schedule compute failed",
						"event", "verify_schedule_invalid",
						"policy_id", p.ID,
						"error", redact.Line(err.Error()),
					)
				} else {
					_ = m.Store.Write(ctx, func(r port.BackupRepo) error {
						return r.UpdateBackupPolicySchedule(p.ID, nextRunPtr, &nv, nowUnix)
					})
					recordEarliest(nv)
				}
			} else if *p.NextVerifyAt > nowUnix {
				recordEarliest(*p.NextVerifyAt)
			} else {
				dueVerify := *p.NextVerifyAt
				nextVerify, err := computeNext(*p.VerifyScheduleExpr, p.Timezone, now)
				if err != nil {
					slog.Warn("backup verify schedule compute failed",
						"event", "verify_schedule_invalid",
						"policy_id", p.ID,
						"error", redact.Line(err.Error()),
					)
				} else {
					_ = m.Store.Write(ctx, func(r port.BackupRepo) error {
						return r.UpdateBackupPolicySchedule(p.ID, nextRunPtr, &nextVerify, nowUnix)
					})
					_, _ = m.startPolicyVerifyAsync(ctx, p, tg, &dueVerify)
					recordEarliest(nextVerify)
				}
			}
		}
	}

	// 3. Evaluate restore drill overdue alerts while Active.
	m.checkRestoreDrills(ctx, policies, targets)

	// 4. Periodic GC of expired incomplete uploads, stale temp dirs, and anchor-pruned tombstones.
	runGCNow := m.sched.claimGC(now, gcInterval)
	if runGCNow {
		m.runGC(ctx)
	}

	return earliest, nil
}

func computeNext(expr, tz string, after time.Time) (int64, error) {
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return 0, err
	}
	sp, err := schedule.Parse(expr)
	if err != nil {
		return 0, err
	}
	nxt, err := sp.Next(after.In(loc), loc)
	if err != nil {
		return 0, err
	}
	return nxt.UTC().Unix(), nil
}
