// Package backup implements the declarative backup scheduler, Hub self-backup
// pipeline, target/policy/snapshot/recovery-key management, and ciphertext
// integrity verification. It is strictly opt-in: zero goroutines, timers, or
// SQLite polling when no policy is enabled.
package backup

import (
	"log/slog"
	"sync/atomic"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// Module is the composition root of the control-plane backup module.
// Domain operations are delegated to minimal-dependency service slices
// (targetService, policyService, recoveryService, runService, snapshotService)
// so handlers cannot cross orthogonal concurrency domains.
type Module struct {
	Store       port.UnitOfWork[port.BackupRepo]
	Sealer      port.Sealer
	Clock       clock.Clock
	IDs         ids.IDs
	Blobs       port.BlobStoreFactory
	Codec       port.BackupCodec
	RecCodec    port.RecoveryKeyCodec
	Hub         port.HubSnapshotter
	MasterKeys  port.MasterKeySnapshotReader
	Relay       port.NodeStreamRelay
	HostStream  port.HostBackupStreamer
	LocalNodeID func() string
	TempDir     string
	Notifier    module.Notifier
	Audit       Auditor
	Observer    LifecycleObserver
	Logger      *slog.Logger

	retentionBlockedTotal atomic.Int64
	gcAbortedTotal        atomic.Int64

	// Orthogonal concurrency domains (never nested across domains):
	//   sched   -> lifecycle state, scheduler loop, inflight WG, GC cadence
	//   spokes  -> active Spoke work entries and per-run cancel functions
	//   pending -> in-flight recovery key ceremony cache
	sched   schedulerState
	spokes  spokeRegistry
	pending pendingKeyStore
}

var _ module.Module = (*Module)(nil)

func (m *Module) logger() *slog.Logger {
	if m.Logger != nil {
		return m.Logger
	}
	return slog.Default()
}

// Name implements module.Module.
func (m *Module) Name() string { return "backup" }

// Contract declares the module's owned tables and wiring boundaries.
func (m *Module) Contract() module.Contract {
	return module.Contract{
		Name: "backup",
		Owns: []string{
			"backup_recovery_keys",
			"backup_targets",
			"backup_policies",
			"backup_runs",
			"backup_snapshots",
			"backup_leases",
		},
		Requires: []string{"store", "sealer", "clock", "ids"},
		Provides: []string{"backup.module"},
	}
}

func (m *Module) targets() targetService {
	return targetService{
		store:                 m.Store,
		sealer:                m.Sealer,
		clock:                 m.Clock,
		ids:                   m.IDs,
		blobs:                 m.Blobs,
		authorizeTarget:       m.authorizeHubTarget,
		openTarget:            m.openTargetStore,
		activation:            m.Activation,
		hasEnabledBoundPolicy: m.hasEnabledBoundPolicy,
		recordAudit:           m.recordAudit,
		resolveTargetAlerts:   m.resolveTargetAlerts,
		emitTargetUnreachable: m.emitTargetUnreachable,
		resolveTargetUnreach:  m.resolveTargetUnreachable,
		reconcileActivation:   m.reconcileActivation,
	}
}

func (m *Module) policies() policyService {
	return policyService{
		store:                 m.Store,
		clock:                 m.Clock,
		ids:                   m.IDs,
		hasEnabledBoundPolicy: m.hasEnabledBoundPolicy,
		resolvePolicyAlerts:   m.resolvePolicyAlerts,
		resolveTargetAlerts:   m.resolveTargetAlerts,
		reconcileActivation:   m.reconcileActivation,
	}
}

func (m *Module) recovery() recoveryService {
	return recoveryService{
		store:    m.Store,
		clock:    m.Clock,
		ids:      m.IDs,
		recCodec: m.RecCodec,
		pending:  &m.pending,
	}
}

func (m *Module) runs() runService {
	return runService{
		store:               m.Store,
		startPolicyRunAsync: m.startPolicyRunAsync,
		cancelRun:           m.spokes.cancelRun,
	}
}

func (m *Module) snapshots() snapshotService {
	return snapshotService{
		store:                m.Store,
		clock:                m.Clock,
		verifyIntegrity:      m.verifySnapshotIntegrity,
		authorizeTarget:      m.authorizeHubTarget,
		openTarget:           m.openTargetStore,
		deleteSnapshotAtomic: m.deleteSnapshotAtomic,
		resolveRestoreDrill:  m.resolveRestoreDrillOverdue,
		resolveVerifyFailed:  m.resolveVerifyFailed,
		emitVerifyFailed:     m.emitVerifyFailed,
		recordAudit:          m.recordAudit,
	}
}

// Ops returns the module's operation definitions.
func (m *Module) Ops() []module.OpDef {
	tg := m.targets()
	pol := m.policies()
	rec := m.recovery()
	rn := m.runs()
	sn := m.snapshots()
	return []module.OpDef{
		authRead(api.OpBackupStatus, m.status),
		authRead(api.OpBackupTargetList, tg.list),
		authRead(api.OpBackupTargetShow, tg.show),
		authWrite(api.OpBackupTargetCreate, tg.create),
		authWrite(api.OpBackupTargetUpdate, tg.update),
		authCritical(api.OpBackupTargetDelete, tg.delete),
		authWrite(api.OpBackupTargetProbe, tg.probe),
		authRead(api.OpBackupRecoveryKeyStatus, rec.status),
		authWrite(api.OpBackupRecoveryKeyInit, rec.init),
		authCritical(api.OpBackupRecoveryKeyRotate, rec.rotate),
		authWrite(api.OpBackupRecoveryKeyConfirm, rec.confirm),
		authRead(api.OpBackupPolicyList, pol.list),
		authRead(api.OpBackupPolicyShow, pol.show),
		authWrite(api.OpBackupPolicyCreate, pol.create),
		authWrite(api.OpBackupPolicyUpdate, pol.update),
		authWrite(api.OpBackupPolicyEnable, pol.enable),
		authWrite(api.OpBackupPolicyDisable, pol.disable),
		authCritical(api.OpBackupPolicyDelete, pol.delete),
		authRead(api.OpBackupPolicyPreview, pol.preview),
		authWriteWithHostCap(api.OpBackupRunStart, module.TypedHostCap(m.runStartHostCap), rn.start),
		authWrite(api.OpBackupRunCancel, rn.cancel),
		authRead(api.OpBackupRunList, rn.list),
		authRead(api.OpBackupRunShow, rn.show),
		authRead(api.OpBackupSnapshotList, sn.list),
		authRead(api.OpBackupSnapshotShow, sn.show),
		authWrite(api.OpBackupSnapshotVerify, sn.verify),
		authWrite(api.OpBackupSnapshotPin, sn.pin),
		authWrite(api.OpBackupSnapshotUnpin, sn.unpin),
		authCritical(api.OpBackupSnapshotDelete, sn.delete),
		authWrite(api.OpBackupSnapshotDrillReport, sn.drillReport),
	}
}

func (m *Module) status(c module.TypedCall[api.Empty]) (any, error) {
	ctx := c.Ctx
	var (
		st        dbackup.StartupState
		policies  []dbackup.Policy
		targets   []dbackup.Target
		snaps     []dbackup.Snapshot
		recKey    dbackup.RecoveryKey
		hasRecKey bool
		instID    string
	)
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		if st, err = r.BackupStartupState(); err != nil {
			return err
		}
		if policies, err = r.ListBackupPolicies(); err != nil {
			return err
		}
		if targets, err = r.ListBackupTargets(); err != nil {
			return err
		}
		if snaps, err = r.ListBackupSnapshots("", false); err != nil {
			return err
		}
		if recKey, hasRecKey, err = r.ActiveRecoveryKey(); err != nil {
			return err
		}
		instID, err = r.InstallationID()
		return err
	}); err != nil {
		return nil, err
	}

	verified := 0
	anyFailedVerify := false
	for _, s := range snaps {
		if s.Verified() {
			verified++
		}
		if s.VerifyState == dbackup.VerifyFailed {
			anyFailedVerify = true
		}
	}

	act := m.Activation()
	var health *string
	if act == dbackup.ActivationActive {
		h := string(dbackup.HealthHealthy)
		degraded := anyFailedVerify
		for _, p := range policies {
			if p.Enabled && p.ConsecutiveFailures >= p.FailureAlertThreshold {
				degraded = true
				break
			}
		}
		for _, tg := range targets {
			if tg.Enabled && tg.ProbeState == dbackup.ProbeFailed {
				degraded = true
				break
			}
		}
		drillOverdue := false
		nowUnix := m.Clock.Now().Unix()
		for _, p := range policies {
			if p.Enabled && isPolicyDrillOverdue(p, snaps, nowUnix) {
				drillOverdue = true
				break
			}
		}
		if degraded {
			h = string(dbackup.HealthDegraded)
		} else if (len(snaps) > 0 && verified == 0) || drillOverdue {
			h = string(dbackup.HealthUnverified)
		}
		health = &h
	}

	res := api.BackupStatusResult{
		Activation:        string(act),
		Health:            health,
		EnabledPolicies:   st.EnabledCount,
		TotalPolicies:     len(policies),
		TotalTargets:      len(targets),
		TotalSnapshots:    len(snaps),
		VerifiedSnapshots: verified,
		InflightRuns:      m.inflightCount(),
		RecoveryKeyActive: hasRecKey,
		InstallationID:    instID,
	}
	if hasRecKey {
		res.RecoveryKeyFP = recKey.Fingerprint
	}
	return res, nil
}
