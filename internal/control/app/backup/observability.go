package backup

import (
	"context"
	"fmt"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	daudit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
)

// Auditor appends records to the control-plane hash-chained audit log.
type Auditor interface {
	Append(ctx context.Context, r daudit.Record) (int64, error)
}

// MetricsSnapshot is the bounded-cardinality OpenMetrics projection for /metrics.
// When Active is false (Dormant), only aircreach_backup_activation 0 is emitted.
type MetricsSnapshot struct {
	Active                 bool
	EnabledPolicies        int
	InflightRuns           int
	SnapshotsTotal         int
	VerifiedSnapshots      int
	FailedVerifySnapshots  int
	ConsecutiveFailuresMax int
	RetentionBlockedTotal  int64
	GCAbortedTotal         int64
}

// BackupMetrics returns a bounded-cardinality snapshot for /metrics.
func (m *Module) BackupMetrics(ctx context.Context) MetricsSnapshot {
	if m.Activation() == dbackup.ActivationDormant {
		return MetricsSnapshot{Active: false}
	}
	snap := MetricsSnapshot{
		Active:                true,
		InflightRuns:          m.inflightCount(),
		RetentionBlockedTotal: m.retentionBlockedTotal.Load(),
		GCAbortedTotal:        m.gcAbortedTotal.Load(),
	}
	if m.Store == nil {
		return snap
	}
	_ = m.Store.Read(ctx, func(r port.BackupRepo) error {
		st, err := r.BackupStartupState()
		if err != nil {
			return err
		}
		snap.EnabledPolicies = st.EnabledCount
		policies, err := r.ListBackupPolicies()
		if err != nil {
			return err
		}
		for _, p := range policies {
			if p.Enabled && p.ConsecutiveFailures > snap.ConsecutiveFailuresMax {
				snap.ConsecutiveFailuresMax = p.ConsecutiveFailures
			}
		}
		snaps, err := r.ListBackupSnapshots("", false)
		if err != nil {
			return err
		}
		snap.SnapshotsTotal = len(snaps)
		for _, s := range snaps {
			if s.Verified() {
				snap.VerifiedSnapshots++
			}
			if s.VerifyState == dbackup.VerifyFailed {
				snap.FailedVerifySnapshots++
			}
		}
		return nil
	})
	return snap
}

func (m *Module) recordAudit(ctx context.Context, actor, via, op, target, outcome, code, detail string) {
	if m.Audit == nil {
		return
	}
	if actor == "" {
		actor = "backup-scheduler"
	}
	if via == "" {
		via = "system"
	}
	rec := daudit.Record{
		RequestID: m.IDs.New(),
		Phase:     daudit.Result,
		Account:   actor,
		Via:       via,
		Op:        op,
		Target:    target,
		Decision:  "allow",
		Outcome:   outcome,
		Code:      code,
		Detail:    redact.Line(detail),
	}
	cctx, cancel := cleanupContext(dbCommitTimeout)
	defer cancel()
	_, _ = m.Audit.Append(cctx, rec)
}

func (m *Module) emitAlert(ctx context.Context, enabled bool, sig dn.AlertSignal) {
	if m.Notifier == nil || !enabled {
		return
	}
	cctx, cancel := cleanupContext(dbCommitTimeout)
	defer cancel()
	_ = m.Notifier.Emit(cctx, sig)
}

func (m *Module) resolveAlert(ctx context.Context, dedupeKey string) {
	if m.Notifier == nil || dedupeKey == "" {
		return
	}
	cctx, cancel := cleanupContext(dbCommitTimeout)
	defer cancel()
	_ = m.Notifier.Emit(cctx, dn.ResolveSignal(dedupeKey))
}

func backupRunFailedKey(policyID string) string { return api.TopicBackupRunFailed + ":" + policyID }
func backupRunConsecutiveKey(policyID string) string {
	return api.TopicBackupRunConsecutiveFailed + ":" + policyID
}
func backupVerifyFailedKey(policyID string) string {
	return api.TopicBackupVerifyFailed + ":" + policyID
}
func backupMisfireSkippedKey(policyID string) string {
	return api.TopicBackupMisfireSkipped + ":" + policyID
}
func backupTargetUnreachableKey(targetID string) string {
	return api.TopicBackupTargetUnreachable + ":" + targetID
}
func backupRestoreDrillOverdueKey(policyID string) string {
	return api.TopicBackupRestoreDrillOverdue + ":" + policyID
}
func backupRetentionBlockedKey(policyID string) string {
	return api.TopicBackupRetentionBlocked + ":" + policyID
}
func backupGCFailedKey(targetID string) string { return api.TopicBackupGCFailed + ":" + targetID }

func (m *Module) emitRunFailed(ctx context.Context, p dbackup.Policy, tg dbackup.Target, consecutive int, errCode, errDetail string) {
	enabled := p.Enabled && tg.Enabled
	safeErr := redact.Line(errDetail)
	m.emitAlert(ctx, enabled, dn.SignalFromDraft(dn.Draft{
		Topic:     api.TopicBackupRunFailed,
		Severity:  dn.Error,
		Subject:   p.Name,
		Title:     dn.T(api.NotifyTitle(api.TopicBackupRunFailed), "policy", p.Name),
		Body:      dn.T(api.NotifyBody(api.TopicBackupRunFailed), "policy", p.Name, "code", errCode, "error", safeErr),
		Audience:  dn.Audience{Kind: dn.Admins},
		DedupeKey: backupRunFailedKey(p.ID),
	}, ""))
	if p.FailureAlertThreshold > 0 && consecutive >= p.FailureAlertThreshold {
		m.emitAlert(ctx, enabled, dn.SignalFromDraft(dn.Draft{
			Topic:     api.TopicBackupRunConsecutiveFailed,
			Severity:  dn.Critical,
			Subject:   p.Name,
			Title:     dn.T(api.NotifyTitle(api.TopicBackupRunConsecutiveFailed), "policy", p.Name),
			Body:      dn.T(api.NotifyBody(api.TopicBackupRunConsecutiveFailed), "policy", p.Name, "count", strconv.Itoa(consecutive), "threshold", strconv.Itoa(p.FailureAlertThreshold), "error", safeErr),
			Audience:  dn.Audience{Kind: dn.Admins},
			DedupeKey: backupRunConsecutiveKey(p.ID),
		}, ""))
	}
	if errCode == "target_permanent_error" || errCode == "target_unavailable" {
		m.emitTargetUnreachable(ctx, tg, enabled, safeErr)
	}
}

func (m *Module) resolveRunAlerts(ctx context.Context, policyID, targetID string) {
	m.resolveAlert(ctx, backupRunFailedKey(policyID))
	m.resolveAlert(ctx, backupRunConsecutiveKey(policyID))
	m.resolveAlert(ctx, backupMisfireSkippedKey(policyID))
	if targetID != "" {
		m.resolveAlert(ctx, backupTargetUnreachableKey(targetID))
	}
}

func (m *Module) emitVerifyFailed(ctx context.Context, p dbackup.Policy, tg dbackup.Target, snapshotID string, cause error) {
	enabled := p.Enabled && tg.Enabled
	safeErr := ""
	if cause != nil {
		safeErr = redact.Line(cause.Error())
	}
	m.emitAlert(ctx, enabled, dn.SignalFromDraft(dn.Draft{
		Topic:     api.TopicBackupVerifyFailed,
		Severity:  dn.Critical,
		Subject:   p.Name,
		Title:     dn.T(api.NotifyTitle(api.TopicBackupVerifyFailed), "policy", p.Name),
		Body:      dn.T(api.NotifyBody(api.TopicBackupVerifyFailed), "policy", p.Name, "snapshot", snapshotID, "error", safeErr),
		Audience:  dn.Audience{Kind: dn.Admins},
		DedupeKey: backupVerifyFailedKey(p.ID),
	}, ""))
}

func (m *Module) resolveVerifyFailed(ctx context.Context, policyID string) {
	m.resolveAlert(ctx, backupVerifyFailedKey(policyID))
}

func (m *Module) emitMisfireSkipped(ctx context.Context, p dbackup.Policy, tg dbackup.Target) {
	enabled := p.Enabled && tg.Enabled
	m.emitAlert(ctx, enabled, dn.SignalFromDraft(dn.Draft{
		Topic:     api.TopicBackupMisfireSkipped,
		Severity:  dn.Warn,
		Subject:   p.Name,
		Title:     dn.T(api.NotifyTitle(api.TopicBackupMisfireSkipped), "policy", p.Name),
		Body:      dn.T(api.NotifyBody(api.TopicBackupMisfireSkipped), "policy", p.Name),
		Audience:  dn.Audience{Kind: dn.Admins},
		DedupeKey: backupMisfireSkippedKey(p.ID),
	}, ""))
}

func (m *Module) emitTargetUnreachable(ctx context.Context, tg dbackup.Target, enabled bool, detail string) {
	m.emitAlert(ctx, enabled, dn.SignalFromDraft(dn.Draft{
		Topic:     api.TopicBackupTargetUnreachable,
		Severity:  dn.Error,
		Subject:   tg.Name,
		Title:     dn.T(api.NotifyTitle(api.TopicBackupTargetUnreachable), "target", tg.Name),
		Body:      dn.T(api.NotifyBody(api.TopicBackupTargetUnreachable), "target", tg.Name, "error", redact.Line(detail)),
		Audience:  dn.Audience{Kind: dn.Admins},
		DedupeKey: backupTargetUnreachableKey(tg.ID),
	}, ""))
}

func (m *Module) resolveTargetUnreachable(ctx context.Context, targetID string) {
	m.resolveAlert(ctx, backupTargetUnreachableKey(targetID))
}

func (m *Module) emitRetentionBlocked(ctx context.Context, p dbackup.Policy, tg dbackup.Target, snapshotID string, cause error) {
	enabled := p.Enabled && tg.Enabled
	safeErr := ""
	if cause != nil {
		safeErr = redact.Line(cause.Error())
	}
	m.emitAlert(ctx, enabled, dn.SignalFromDraft(dn.Draft{
		Topic:     api.TopicBackupRetentionBlocked,
		Severity:  dn.Warn,
		Subject:   p.Name,
		Title:     dn.T(api.NotifyTitle(api.TopicBackupRetentionBlocked), "policy", p.Name),
		Body:      dn.T(api.NotifyBody(api.TopicBackupRetentionBlocked), "policy", p.Name, "snapshot", snapshotID, "error", safeErr),
		Audience:  dn.Audience{Kind: dn.Admins},
		DedupeKey: backupRetentionBlockedKey(p.ID),
	}, ""))
}

func (m *Module) resolveRetentionBlocked(ctx context.Context, policyID string) {
	m.resolveAlert(ctx, backupRetentionBlockedKey(policyID))
}

func (m *Module) emitGCFailed(ctx context.Context, tg dbackup.Target, enabled bool, cause error) {
	safeErr := ""
	if cause != nil {
		safeErr = redact.Line(cause.Error())
	}
	m.emitAlert(ctx, enabled, dn.SignalFromDraft(dn.Draft{
		Topic:     api.TopicBackupGCFailed,
		Severity:  dn.Warn,
		Subject:   tg.Name,
		Title:     dn.T(api.NotifyTitle(api.TopicBackupGCFailed), "target", tg.Name),
		Body:      dn.T(api.NotifyBody(api.TopicBackupGCFailed), "target", tg.Name, "error", safeErr),
		Audience:  dn.Audience{Kind: dn.Admins},
		DedupeKey: backupGCFailedKey(tg.ID),
	}, ""))
}

func (m *Module) resolveGCFailed(ctx context.Context, targetID string) {
	m.resolveAlert(ctx, backupGCFailedKey(targetID))
}

func (m *Module) emitRestoreDrillOverdue(ctx context.Context, p dbackup.Policy, tg dbackup.Target) {
	enabled := p.Enabled && tg.Enabled
	m.emitAlert(ctx, enabled, dn.SignalFromDraft(dn.Draft{
		Topic:     api.TopicBackupRestoreDrillOverdue,
		Severity:  dn.Warn,
		Subject:   p.Name,
		Title:     dn.T(api.NotifyTitle(api.TopicBackupRestoreDrillOverdue), "policy", p.Name),
		Body:      dn.T(api.NotifyBody(api.TopicBackupRestoreDrillOverdue), "policy", p.Name, "days", strconv.Itoa(p.RestoreDrillDays)),
		Audience:  dn.Audience{Kind: dn.Admins},
		DedupeKey: backupRestoreDrillOverdueKey(p.ID),
	}, ""))
}

func (m *Module) resolveRestoreDrillOverdue(ctx context.Context, policyID string) {
	m.resolveAlert(ctx, backupRestoreDrillOverdueKey(policyID))
}

func (m *Module) hasEnabledBoundPolicy(ctx context.Context, targetID string) bool {
	if targetID == "" || m.Store == nil {
		return false
	}
	var active bool
	_ = m.Store.Read(ctx, func(r port.BackupRepo) error {
		pols, err := r.ListBackupPoliciesByTarget(targetID)
		if err != nil {
			return err
		}
		for _, p := range pols {
			if p.Enabled {
				active = true
				break
			}
		}
		return nil
	})
	return active
}

func (m *Module) resolvePolicyOnlyAlerts(ctx context.Context, policyID string) {
	m.resolveAlert(ctx, backupRunFailedKey(policyID))
	m.resolveAlert(ctx, backupRunConsecutiveKey(policyID))
	m.resolveAlert(ctx, backupVerifyFailedKey(policyID))
	m.resolveAlert(ctx, backupMisfireSkippedKey(policyID))
	m.resolveAlert(ctx, backupRestoreDrillOverdueKey(policyID))
	m.resolveAlert(ctx, backupRetentionBlockedKey(policyID))
}

func (m *Module) resolvePolicyAlerts(ctx context.Context, policyID, targetID string) {
	m.resolvePolicyOnlyAlerts(ctx, policyID)
	if targetID != "" && !m.hasEnabledBoundPolicy(ctx, targetID) {
		m.resolveAlert(ctx, backupTargetUnreachableKey(targetID))
		m.resolveAlert(ctx, backupGCFailedKey(targetID))
	}
}

func (m *Module) resolveTargetAlerts(ctx context.Context, targetID string, includeBoundPolicies bool) {
	if targetID == "" {
		return
	}
	m.resolveAlert(ctx, backupTargetUnreachableKey(targetID))
	m.resolveAlert(ctx, backupGCFailedKey(targetID))
	if !includeBoundPolicies || m.Store == nil {
		return
	}
	var pols []dbackup.Policy
	_ = m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		pols, err = r.ListBackupPoliciesByTarget(targetID)
		return err
	})
	for _, p := range pols {
		m.resolvePolicyOnlyAlerts(ctx, p.ID)
	}
}

func isPolicyDrillOverdue(p dbackup.Policy, snaps []dbackup.Snapshot, nowUnix int64) bool {
	if p.RestoreDrillDays <= 0 || len(snaps) == 0 {
		return false
	}
	cutoff := nowUnix - int64(p.RestoreDrillDays)*86400
	var latestDrill int64
	var oldestSnap int64
	for _, s := range snaps {
		if s.PolicyID != p.ID || s.DeletedAt != nil {
			continue
		}
		if oldestSnap == 0 || s.CreatedAt < oldestSnap {
			oldestSnap = s.CreatedAt
		}
		if s.VerifyState == dbackup.VerifyRestore && s.VerifiedAt != nil && *s.VerifiedAt > latestDrill {
			latestDrill = *s.VerifiedAt
		}
	}
	if oldestSnap == 0 {
		return false
	}
	if latestDrill > 0 {
		return latestDrill < cutoff
	}
	return oldestSnap < cutoff
}

func (m *Module) checkRestoreDrills(ctx context.Context, policies []dbackup.Policy, targets map[string]dbackup.Target) {
	nowUnix := m.Clock.Now().Unix()
	var snaps []dbackup.Snapshot
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		snaps, err = r.ListBackupSnapshots("", false)
		return err
	}); err != nil {
		return
	}
	for _, p := range policies {
		if !p.Enabled || p.RestoreDrillDays <= 0 {
			continue
		}
		tg, ok := targets[p.TargetID]
		if !ok || !tg.Enabled {
			continue
		}
		if isPolicyDrillOverdue(p, snaps, nowUnix) {
			m.emitRestoreDrillOverdue(ctx, p, tg)
		} else {
			m.resolveRestoreDrillOverdue(ctx, p.ID)
		}
	}
}

func formatAuditDetail(format string, args ...any) string {
	return redact.Line(fmt.Sprintf(format, args...))
}

var _ port.MetricsCollector = (*Module)(nil)

// CollectMetrics implements port.MetricsCollector, exposing bounded-cardinality
// backup scheduler metrics in OpenMetrics family form.
func (m *Module) CollectMetrics(ctx context.Context) []port.MetricFamily {
	snap := m.BackupMetrics(ctx)
	if !snap.Active {
		return []port.MetricFamily{
			{
				Name:    "aircreach_backup_activation",
				Help:    "Whether the backup scheduler is active (1) or dormant (0).",
				Kind:    port.MetricGauge,
				Samples: []port.MetricSample{{Value: 0}},
			},
		}
	}
	return []port.MetricFamily{
		{
			Name:    "aircreach_backup_activation",
			Help:    "Whether the backup scheduler is active (1) or dormant (0).",
			Kind:    port.MetricGauge,
			Samples: []port.MetricSample{{Value: 1}},
		},
		{
			Name:    "aircreach_backup_enabled_policies",
			Help:    "Number of enabled backup policies on enabled targets.",
			Kind:    port.MetricGauge,
			Samples: []port.MetricSample{{Value: float64(snap.EnabledPolicies)}},
		},
		{
			Name:    "aircreach_backup_inflight_runs",
			Help:    "Current number of inflight backup or verify runs.",
			Kind:    port.MetricGauge,
			Samples: []port.MetricSample{{Value: float64(snap.InflightRuns)}},
		},
		{
			Name:    "aircreach_backup_snapshots_total",
			Help:    "Current number of alive backup snapshots.",
			Kind:    port.MetricGauge,
			Samples: []port.MetricSample{{Value: float64(snap.SnapshotsTotal)}},
		},
		{
			Name:    "aircreach_backup_verified_snapshots_total",
			Help:    "Current number of verified backup snapshots.",
			Kind:    port.MetricGauge,
			Samples: []port.MetricSample{{Value: float64(snap.VerifiedSnapshots)}},
		},
		{
			Name:    "aircreach_backup_failed_verify_snapshots_total",
			Help:    "Current number of snapshots in verify_failed state.",
			Kind:    port.MetricGauge,
			Samples: []port.MetricSample{{Value: float64(snap.FailedVerifySnapshots)}},
		},
		{
			Name:    "aircreach_backup_consecutive_failures_max",
			Help:    "Maximum consecutive failures across enabled policies.",
			Kind:    port.MetricGauge,
			Samples: []port.MetricSample{{Value: float64(snap.ConsecutiveFailuresMax)}},
		},
		{
			Name:    "aircreach_backup_retention_blocked_total",
			Help:    "Cumulative snapshots whose retention delete was blocked by object lock.",
			Kind:    port.MetricCounter,
			Samples: []port.MetricSample{{Value: float64(snap.RetentionBlockedTotal)}},
		},
		{
			Name:    "aircreach_backup_gc_aborted_total",
			Help:    "Cumulative expired incomplete uploads aborted by backup GC.",
			Kind:    port.MetricCounter,
			Samples: []port.MetricSample{{Value: float64(snap.GCAbortedTotal)}},
		},
	}
}
