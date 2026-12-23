package backup

import (
	"context"
	"log/slog"
	"strings"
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

	m.mu.Lock()
	m.stopped = false
	m.baseCtx, m.baseCancel = context.WithCancel(ctx)
	m.enabledCount = st.EnabledCount
	if st.EnabledCount > 0 {
		m.startLoopLocked()
	}
	m.mu.Unlock()
	return nil
}

// Stop cancels any active scheduler goroutine and waits for it to exit.
func (m *Module) Stop() {
	m.mu.Lock()
	m.stopped = true
	cancel := m.baseCancel
	done := m.loopDone
	runCancels := make([]context.CancelFunc, 0, len(m.runCancels))
	for _, rc := range m.runCancels {
		runCancels = append(runCancels, rc)
	}
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, rc := range runCancels {
		rc()
	}
	if done != nil {
		<-done
	}
	m.inflightWG.Wait()
}

// Activation returns the current Dormant/Active state.
func (m *Module) Activation() dbackup.ActivationState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lcState == stateDormant {
		return dbackup.ActivationDormant
	}
	return dbackup.ActivationActive
}

// GoroutineActive reports whether the background scheduler goroutine is running.
func (m *Module) GoroutineActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.loopRunning
}

func (m *Module) inflightCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inflight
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
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabledCount = st.EnabledCount
	if m.stopped {
		return
	}
	switch {
	case m.enabledCount > 0:
		if !m.loopRunning {
			if m.baseCtx == nil {
				m.baseCtx, m.baseCancel = context.WithCancel(context.Background())
			}
			m.startLoopLocked()
		} else {
			m.lcState = stateActive
			m.signalWakeLocked()
		}
	case m.enabledCount == 0:
		if m.loopRunning {
			m.lcState = stateDraining
			m.signalWakeLocked()
		} else if m.inflight == 0 {
			m.lcState = stateDormant
		}
	}
}

func (m *Module) finishLoopLocked(done chan struct{}) {
	if m.loopDone == done {
		m.loopRunning = false
		if m.enabledCount == 0 && m.inflight == 0 {
			m.lcState = stateDormant
		}
	}
}

func (m *Module) startLoopLocked() {
	if m.loopRunning || m.stopped {
		return
	}
	m.lcState = stateActive
	m.loopRunning = true
	m.wakeCh = make(chan struct{}, 1)
	done := make(chan struct{})
	m.loopDone = done
	loopCtx := m.baseCtx
	go func() {
		defer func() {
			m.mu.Lock()
			m.finishLoopLocked(done)
			m.mu.Unlock()
			close(done)
		}()
		m.schedulerLoop(loopCtx, done)
	}()
}

func (m *Module) signalWakeLocked() {
	if m.wakeCh == nil {
		return
	}
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

func (m *Module) trackInflightStart(runID string, cancel context.CancelFunc) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return false
	}
	m.inflight++
	if m.lcState == stateDormant {
		m.lcState = stateActive
	}
	if m.runCancels == nil {
		m.runCancels = map[string]context.CancelFunc{}
	}
	m.runCancels[runID] = cancel
	m.inflightWG.Add(1)
	return true
}

func (m *Module) trackInflightEnd(runID string) {
	m.mu.Lock()
	delete(m.runCancels, runID)
	m.inflight--
	if m.enabledCount == 0 && m.inflight == 0 && !m.loopRunning {
		m.lcState = stateDormant
	}
	m.signalWakeLocked()
	m.mu.Unlock()
	m.inflightWG.Done()
}

func (m *Module) schedulerLoop(ctx context.Context, done chan struct{}) {
	for {
		m.mu.Lock()
		if m.stopped || (m.lcState == stateDraining && m.enabledCount == 0 && m.inflight == 0) {
			m.finishLoopLocked(done)
			m.mu.Unlock()
			return
		}
		wakeCh := m.wakeCh
		m.mu.Unlock()

		nextWake, err := m.tickScheduled(ctx)
		if err != nil && ctx.Err() != nil {
			m.mu.Lock()
			m.finishLoopLocked(done)
			m.mu.Unlock()
			return
		}

		// Re-check draining after tick under the same lock that clears loopRunning.
		m.mu.Lock()
		if m.stopped || (m.enabledCount == 0 && m.inflight == 0) {
			m.finishLoopLocked(done)
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()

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
			m.mu.Lock()
			m.finishLoopLocked(done)
			m.mu.Unlock()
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
	m.mu.Lock()
	runGCNow := m.lastGCAt.IsZero() || now.Sub(m.lastGCAt) >= gcInterval
	if runGCNow {
		m.lastGCAt = now
	}
	m.mu.Unlock()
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
