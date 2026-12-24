// Package backup implements the declarative backup scheduler, Hub self-backup
// pipeline, target/policy/snapshot/recovery-key management, and ciphertext
// integrity verification. It is strictly opt-in: zero goroutines, timers, or
// SQLite polling when no policy is enabled.
package backup

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/schedule"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

const (
	pendingKeyTTL  = 15 * time.Minute
	maxPendingKeys = 16
)

// Module is the control-plane backup module.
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

// Ops returns the module's operation definitions.
func (m *Module) Ops() []module.OpDef {
	authMeta := api.OpMeta{Mode: api.ModeAuthorized}
	sysRes := module.Kind(module.System)
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpBackupStatus, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.status),
		module.Typed(module.OpDef{Op: api.OpBackupTargetList, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.targetList),
		module.Typed(module.OpDef{Op: api.OpBackupTargetShow, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.targetShow),
		module.Typed(module.OpDef{Op: api.OpBackupTargetCreate, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.targetCreate),
		module.Typed(module.OpDef{Op: api.OpBackupTargetUpdate, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.targetUpdate),
		module.Typed(module.OpDef{Op: api.OpBackupTargetDelete, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: sysRes}, m.targetDelete),
		module.Typed(module.OpDef{Op: api.OpBackupTargetProbe, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.targetProbe),

		module.Typed(module.OpDef{Op: api.OpBackupRecoveryKeyStatus, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.recoveryKeyStatus),
		module.Typed(module.OpDef{Op: api.OpBackupRecoveryKeyInit, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.recoveryKeyInit),
		module.Typed(module.OpDef{Op: api.OpBackupRecoveryKeyConfirm, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.recoveryKeyConfirm),
		module.Typed(module.OpDef{Op: api.OpBackupRecoveryKeyRotate, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: sysRes}, m.recoveryKeyRotate),

		module.Typed(module.OpDef{Op: api.OpBackupPolicyList, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.policyList),
		module.Typed(module.OpDef{Op: api.OpBackupPolicyShow, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.policyShow),
		module.Typed(module.OpDef{Op: api.OpBackupPolicyCreate, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.policyCreate),
		module.Typed(module.OpDef{Op: api.OpBackupPolicyUpdate, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.policyUpdate),
		module.Typed(module.OpDef{Op: api.OpBackupPolicyEnable, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.policyEnable),
		module.Typed(module.OpDef{Op: api.OpBackupPolicyDisable, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.policyDisable),
		module.Typed(module.OpDef{Op: api.OpBackupPolicyDelete, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: sysRes}, m.policyDelete),
		module.Typed(module.OpDef{Op: api.OpBackupPolicyPreview, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.policyPreview),

		module.Typed(module.OpDef{Op: api.OpBackupRunStart, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.runStart),
		module.Typed(module.OpDef{Op: api.OpBackupRunCancel, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.runCancel),
		module.Typed(module.OpDef{Op: api.OpBackupRunList, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.runList),
		module.Typed(module.OpDef{Op: api.OpBackupRunShow, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.runShow),

		module.Typed(module.OpDef{Op: api.OpBackupSnapshotList, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.snapshotList),
		module.Typed(module.OpDef{Op: api.OpBackupSnapshotShow, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.snapshotShow),
		module.Typed(module.OpDef{Op: api.OpBackupSnapshotVerify, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.snapshotVerify),
		module.Typed(module.OpDef{Op: api.OpBackupSnapshotPin, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.snapshotPin),
		module.Typed(module.OpDef{Op: api.OpBackupSnapshotUnpin, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.snapshotUnpin),
		module.Typed(module.OpDef{Op: api.OpBackupSnapshotDelete, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: sysRes}, m.snapshotDelete),
		module.Typed(module.OpDef{Op: api.OpBackupSnapshotDrillReport, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.snapshotDrillReport),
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

func (m *Module) targetList(c module.TypedCall[api.Empty]) (any, error) {
	ctx := c.Ctx
	var list []dbackup.Target
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		list, err = r.ListBackupTargets()
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]api.BackupTargetInfo, 0, len(list))
	for _, tg := range list {
		out = append(out, targetToAPI(tg))
	}
	return api.BackupTargetListResult{Targets: out}, nil
}

func (m *Module) targetShow(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var tg dbackup.Target
	var ok bool
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		tg, ok, err = r.GetBackupTarget(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.New(fault.NotFound, "backup target %q not found", p.ID)
	}
	return targetToAPI(tg), nil
}

func (m *Module) targetCreate(c module.TypedCall[api.BackupTargetCreateParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	now := m.Clock.Now().Unix()
	id := m.IDs.New()
	var nodeID *string
	if strings.TrimSpace(p.NodeID) != "" {
		v := strings.TrimSpace(p.NodeID)
		nodeID = &v
	}

	tg := dbackup.Target{
		ID:                id,
		Name:              strings.TrimSpace(p.Name),
		Kind:              dbackup.TargetKind(p.Kind),
		NodeID:            nodeID,
		ConfigJSON:        string(p.Config),
		TransferMode:      dbackup.TransferMode(p.TransferMode),
		NetworkScope:      dbackup.NetworkScope(p.NetworkScope),
		ConditionalCreate: dbackup.ConditionalCreate(p.ConditionalCreate),
		RetentionLockJSON: string(p.RetentionLock),
		Enabled:           p.Enabled,
		ProbeState:        dbackup.ProbeUnprobed,
		CreatedBy:         c.Caller.User,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := dbackup.ValidateTarget(tg); err != nil {
		return nil, err
	}

	if tg.Kind == dbackup.TargetFilesystem {
		if len(p.Secret) > 0 && string(p.Secret) != "null" {
			return nil, fault.New(fault.Invalid, "filesystem target must not include secret")
		}
	} else {
		if len(p.Secret) == 0 {
			return nil, fault.New(fault.Invalid, "%s target requires secret", tg.Kind)
		}
		if tg.Kind == dbackup.TargetS3 {
			if _, err := dbackup.ParseS3Secret(p.Secret); err != nil {
				return nil, err
			}
		} else if tg.Kind == dbackup.TargetSFTP {
			scfg, _ := dbackup.ParseSFTPConfig(tg.ConfigJSON)
			if _, err := dbackup.ParseSFTPSecret(p.Secret, scfg.Auth); err != nil {
				return nil, err
			}
		}
		sealed, err := m.Sealer.Seal(port.Binding{Table: "backup_targets", Row: id, Purpose: "backup-target-secret"}, p.Secret)
		if err != nil {
			return nil, err
		}
		tg.SecretSealed = sealed
	}

	if p.GenerateTargetKey {
		tk := m.IDs.Secret(32)
		sealedTK, err := m.Sealer.Seal(port.Binding{Table: "backup_targets", Row: id, Purpose: "backup-target-key"}, tk)
		clear(tk)
		if err != nil {
			return nil, err
		}
		tg.TargetKeySealed = sealedTK
	}

	module.Crashpoint("ctl.backup:before-commit")
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		return r.InsertBackupTarget(tg)
	}); err != nil {
		return nil, err
	}
	module.Crashpoint("ctl.backup:after")
	if tg.NetworkScope == dbackup.NetworkPrivateAllowed {
		m.recordAudit(ctx, c.Caller.User, "api", "backup.target.private_allowed", tg.ID, "ok", "",
			formatAuditDetail("target=%s kind=%s network_scope=private_allowed", tg.Name, tg.Kind))
	}
	m.reconcileActivation(ctx)
	return targetToAPI(tg), nil
}

func (m *Module) targetUpdate(c module.TypedCall[api.BackupTargetUpdateParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	if p.SecretAction != string(dbackup.SecretKeep) && p.SecretAction != string(dbackup.SecretReplace) {
		return nil, fault.New(fault.Invalid, "secret_action must be 'keep' or 'replace'")
	}

	// Read target kind first so secret validation and Sealer.Seal run outside SQLite write tx.
	var initial dbackup.Target
	var found bool
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		initial, found, err = r.GetBackupTarget(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !found {
		return nil, fault.New(fault.NotFound, "backup target %q not found", p.ID)
	}

	var newSealed []byte
	if p.SecretAction == string(dbackup.SecretReplace) {
		if initial.Kind == dbackup.TargetFilesystem {
			return nil, fault.New(fault.Invalid, "filesystem target has no secret to replace")
		}
		if len(p.Secret) == 0 {
			return nil, fault.New(fault.Invalid, "secret is required when secret_action is 'replace'")
		}
		switch initial.Kind {
		case dbackup.TargetS3:
			if _, err := dbackup.ParseS3Secret(p.Secret); err != nil {
				return nil, err
			}
		case dbackup.TargetSFTP:
			scfg, err := dbackup.ParseSFTPConfig(string(p.Config))
			if err != nil {
				return nil, err
			}
			if _, err := dbackup.ParseSFTPSecret(p.Secret, scfg.Auth); err != nil {
				return nil, err
			}
		}
		var err error
		newSealed, err = m.Sealer.Seal(port.Binding{Table: "backup_targets", Row: initial.ID, Purpose: "backup-target-secret"}, p.Secret)
		if err != nil {
			return nil, err
		}
	}

	var updated dbackup.Target
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		cur, ok, err := r.GetBackupTarget(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "backup target %q not found", p.ID)
		}
		needReprobe := cur.ConfigJSON != string(p.Config) ||
			cur.NetworkScope != dbackup.NetworkScope(p.NetworkScope) ||
			cur.TransferMode != dbackup.TransferMode(p.TransferMode) ||
			cur.ConditionalCreate != dbackup.ConditionalCreate(p.ConditionalCreate) ||
			cur.RetentionLockJSON != string(p.RetentionLock) ||
			p.SecretAction == string(dbackup.SecretReplace)

		cur.Name = strings.TrimSpace(p.Name)
		cur.ConfigJSON = string(p.Config)
		cur.TransferMode = dbackup.TransferMode(p.TransferMode)
		cur.NetworkScope = dbackup.NetworkScope(p.NetworkScope)
		cur.ConditionalCreate = dbackup.ConditionalCreate(p.ConditionalCreate)
		cur.RetentionLockJSON = string(p.RetentionLock)
		cur.Enabled = p.Enabled
		cur.UpdatedAt = m.Clock.Now().Unix()
		if p.SecretAction == string(dbackup.SecretReplace) {
			cur.SecretSealed = newSealed
		}
		if needReprobe {
			cur.ProbeState = dbackup.ProbeUnprobed
			cur.ProbeDetail = ""
			cur.ProbedAt = nil
		}
		if err := dbackup.ValidateTarget(cur); err != nil {
			return err
		}

		// Check lateral-movement isolation atomically inside the write transaction.
		if cur.TransferMode == dbackup.TransferDirect {
			linked, err := r.ListBackupPoliciesByTarget(cur.ID)
			if err != nil {
				return err
			}
			if len(linked) > 1 {
				kinds := make([]dbackup.SourceKind, len(linked))
				for i, lp := range linked {
					kinds[i] = lp.SourceKind
				}
				for i, k := range kinds {
					others := append(append([]dbackup.SourceKind(nil), kinds[:i]...), kinds[i+1:]...)
					if err := dbackup.ValidateTargetSharing(cur.TransferMode, k, others); err != nil {
						return err
					}
				}
			}
		}
		if err := r.UpdateBackupTarget(cur); err != nil {
			return err
		}
		updated = cur
		return nil
	}); err != nil {
		return nil, err
	}
	if updated.NetworkScope == dbackup.NetworkPrivateAllowed {
		m.recordAudit(ctx, c.Caller.User, "api", "backup.target.private_allowed", updated.ID, "ok", "",
			formatAuditDetail("target=%s kind=%s network_scope=private_allowed", updated.Name, updated.Kind))
	}
	if !updated.Enabled {
		m.resolveTargetAlerts(ctx, updated.ID, true)
	}
	m.reconcileActivation(ctx)
	return targetToAPI(updated), nil
}

func (m *Module) targetDelete(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	module.Crashpoint("ctl.backup:before-commit")
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		return r.DeleteBackupTarget(p.ID)
	}); err != nil {
		return nil, err
	}
	module.Crashpoint("ctl.backup:after")
	m.resolveTargetAlerts(ctx, p.ID, false)
	m.reconcileActivation(ctx)
	return api.OpResult{}, nil
}

// targetProbe is a pure synchronous RPC that NEVER wakes or activates the scheduler.
func (m *Module) targetProbe(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var tg dbackup.Target
	var ok bool
	var bound []dbackup.Policy
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		tg, ok, err = r.GetBackupTarget(p.ID)
		if err != nil || !ok {
			return err
		}
		allPols, err := r.ListBackupPolicies()
		if err != nil {
			return err
		}
		for _, pol := range allPols {
			if pol.TargetID == tg.ID {
				bound = append(bound, pol)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.New(fault.NotFound, "backup target %q not found", p.ID)
	}
	if m.Blobs == nil {
		return nil, fault.New(fault.Internal, "blobstore factory not configured")
	}
	cap, err := m.authorizeHubTarget(tg, scopeProbe{bound: bound})
	if errors.Is(err, ErrSpokeLocalTarget) {
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	store, err := m.openTargetStore(ctx, cap)
	now := m.Clock.Now().Unix()
	if err != nil {
		_ = m.Store.Write(ctx, func(r port.BackupRepo) error {
			return r.UpdateBackupTargetProbe(tg.ID, dbackup.ProbeFailed, err.Error(), now)
		})
		m.emitTargetUnreachable(ctx, tg, tg.Enabled && m.Activation() == dbackup.ActivationActive && m.hasEnabledBoundPolicy(ctx, tg.ID), err.Error())
		return api.BackupTargetProbeResult{
			TargetID:   tg.ID,
			Reachable:  false,
			ProbeState: string(dbackup.ProbeFailed),
			Detail:     err.Error(),
			ProbedAt:   now,
		}, nil
	}
	rep, perr := store.Probe(ctx)
	state := dbackup.ProbePassed
	detail := rep.Detail
	if perr != nil {
		state = dbackup.ProbeFailed
		if detail == "" {
			detail = perr.Error()
		}
	}
	_ = m.Store.Write(ctx, func(r port.BackupRepo) error {
		return r.UpdateBackupTargetProbe(tg.ID, state, detail, now)
	})
	if state == dbackup.ProbeFailed {
		m.emitTargetUnreachable(ctx, tg, tg.Enabled && m.Activation() == dbackup.ActivationActive && m.hasEnabledBoundPolicy(ctx, tg.ID), detail)
	} else {
		m.resolveTargetUnreachable(ctx, tg.ID)
	}
	return api.BackupTargetProbeResult{
		TargetID:                   tg.ID,
		Reachable:                  rep.Reachable,
		ConditionalCreateSupported: rep.ConditionalCreateSupported,
		ObjectLockSupported:        rep.ObjectLockSupported,
		FsyncSupported:             rep.FsyncSupported,
		ProbeState:                 string(state),
		Detail:                     detail,
		ProbedAt:                   now,
	}, nil
}

func (m *Module) recoveryKeyStatus(c module.TypedCall[api.Empty]) (any, error) {
	ctx := c.Ctx
	var keys []dbackup.RecoveryKey
	counts := map[string]int{}
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		keys, err = r.ListRecoveryKeys()
		if err != nil {
			return err
		}
		for _, k := range keys {
			n, err := r.CountSnapshotsByRecoveryFP(k.Fingerprint)
			if err != nil {
				return err
			}
			counts[k.Fingerprint] = n
		}
		return nil
	}); err != nil {
		return nil, err
	}
	out := make([]api.BackupRecoveryKeyInfo, 0, len(keys))
	var active *api.BackupRecoveryKeyInfo
	for _, k := range keys {
		info := api.BackupRecoveryKeyInfo{
			ID:            k.ID,
			Fingerprint:   k.Fingerprint,
			Active:        k.Active,
			SnapshotCount: counts[k.Fingerprint],
			CreatedBy:     k.CreatedBy,
			CreatedAt:     k.CreatedAt,
			RetiredAt:     k.RetiredAt,
		}
		out = append(out, info)
		if k.Active {
			cp := info
			active = &cp
		}
	}
	return api.BackupRecoveryKeyStatusResult{Active: active, Keys: out}, nil
}

func (m *Module) recoveryKeyInit(c module.TypedCall[api.BackupRecoveryKeyInitParams]) (any, error) {
	ctx := c.Ctx
	return m.startRecoveryCeremony(ctx, c, false)
}

func (m *Module) recoveryKeyRotate(c module.TypedCall[api.BackupRecoveryKeyInitParams]) (any, error) {
	ctx := c.Ctx
	return m.startRecoveryCeremony(ctx, c, true)
}

func (m *Module) startRecoveryCeremony(ctx context.Context, c module.TypedCall[api.BackupRecoveryKeyInitParams], isRotate bool) (any, error) {
	p := c.Params
	var active dbackup.RecoveryKey
	var hasActive bool
	var prevSnaps int
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		active, hasActive, err = r.ActiveRecoveryKey()
		if err != nil {
			return err
		}
		if hasActive {
			prevSnaps, err = r.CountSnapshotsByRecoveryFP(active.Fingerprint)
		}
		return err
	}); err != nil {
		return nil, err
	}
	if !isRotate && hasActive {
		return nil, fault.New(fault.Conflict, "an active recovery key already exists; use rotate")
	}
	if isRotate && !hasActive {
		return nil, fault.New(fault.NotFound, "no active recovery key to rotate; use init")
	}

	var pub []byte
	var fp, carrier string
	if strings.TrimSpace(p.PubX25519B64) != "" {
		rawPub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p.PubX25519B64))
		if err != nil || len(rawPub) != 32 {
			return nil, fault.New(fault.Invalid, "pub_x25519_b64 must decode to 32 bytes")
		}
		pub = rawPub
		// Derive fingerprint using RecCodec or compute via standard formula.
		if m.RecCodec == nil {
			return nil, fault.New(fault.Internal, "recovery key codec not configured")
		}
		fp = fingerprintPub(pub)
	} else {
		if m.RecCodec == nil {
			return nil, fault.New(fault.Internal, "recovery key codec not configured")
		}
		if p.Format != "bech32" && p.Format != "mnemonic" {
			return nil, fault.New(fault.Invalid, "format must be 'bech32' or 'mnemonic'")
		}
		seed, gpub, gfp, err := m.RecCodec.Generate()
		if err != nil {
			return nil, err
		}
		defer clear(seed)
		if p.Format == "bech32" {
			carrier, err = m.RecCodec.EncodeBech32(seed)
		} else {
			carrier, err = m.RecCodec.EncodeMnemonic(seed)
		}
		if err != nil {
			return nil, err
		}
		pub, fp = gpub, gfp
	}

	pendingID := m.IDs.New()
	confirmCode := fp[len(fp)-8:]
	nowUnix := m.Clock.Now().Unix()
	m.pending.put(pendingID, pendingRecoveryKey{
		id:          m.IDs.New(),
		pub:         pub,
		fingerprint: fp,
		confirmCode: confirmCode,
		isRotate:    isRotate,
		createdBy:   c.Caller.User,
		createdAt:   nowUnix,
	}, nowUnix)

	res := api.BackupRecoveryKeyInitResult{
		PendingID:     pendingID,
		Fingerprint:   fp,
		ConfirmHint:   "enter the last 8 hex characters of the fingerprint",
		Carrier:       carrier,
		PreviousSnaps: prevSnaps,
	}
	if hasActive {
		res.PreviousKeyFP = active.Fingerprint
	}
	return res, nil
}

func (m *Module) recoveryKeyConfirm(c module.TypedCall[api.BackupRecoveryKeyConfirmParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	pend, ok := m.pending.get(p.PendingID, m.Clock.Now().Unix())
	if !ok {
		return nil, fault.New(fault.NotFound, "pending recovery key ceremony %q not found", p.PendingID)
	}
	if !strings.EqualFold(strings.TrimSpace(p.Code), pend.confirmCode) {
		return nil, fault.New(fault.Invalid, "recovery key confirmation code does not match")
	}

	now := m.Clock.Now().Unix()
	rk := dbackup.RecoveryKey{
		ID:          pend.id,
		Fingerprint: pend.fingerprint,
		PubX25519:   pend.pub,
		Active:      true,
		CreatedBy:   pend.createdBy,
		CreatedAt:   now,
	}
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		if pend.isRotate {
			if err := r.RetireActiveRecoveryKeys(now); err != nil {
				return err
			}
		}
		return r.InsertRecoveryKey(rk)
	}); err != nil {
		return nil, err
	}

	m.pending.delete(p.PendingID)

	return api.BackupRecoveryKeyInfo{
		ID:          rk.ID,
		Fingerprint: rk.Fingerprint,
		Active:      true,
		CreatedBy:   rk.CreatedBy,
		CreatedAt:   rk.CreatedAt,
	}, nil
}

func (m *Module) policyList(c module.TypedCall[api.Empty]) (any, error) {
	ctx := c.Ctx
	var list []dbackup.Policy
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		list, err = r.ListBackupPolicies()
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]api.BackupPolicyInfo, 0, len(list))
	for _, p := range list {
		out = append(out, policyToAPI(p))
	}
	return api.BackupPolicyListResult{Policies: out}, nil
}

func (m *Module) policyShow(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var pol dbackup.Policy
	var ok bool
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		pol, ok, err = r.GetBackupPolicy(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.New(fault.NotFound, "backup policy %q not found", p.ID)
	}
	return policyToAPI(pol), nil
}

func (m *Module) policyCreate(c module.TypedCall[api.BackupPolicyCreateParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	if p.Enabled == nil || p.RestoreDrillDays == nil || p.FailureAlertThreshold == nil {
		return nil, fault.New(fault.Invalid, "enabled, restore_drill_days, and failure_alert_threshold are required")
	}
	now := m.Clock.Now()
	nowUnix := now.Unix()
	pol := dbackup.Policy{
		ID:                    m.IDs.New(),
		Name:                  strings.TrimSpace(p.Name),
		SourceKind:            dbackup.SourceKind(p.SourceKind),
		NodeID:                p.NodeID,
		SourceSpecJSON:        string(p.SourceSpec),
		TargetID:              p.TargetID,
		ScheduleExpr:          p.ScheduleExpr,
		Timezone:              p.Timezone,
		MisfirePolicy:         dbackup.MisfirePolicy(p.MisfirePolicy),
		RetentionJSON:         string(p.Retention),
		VerifyScheduleExpr:    p.VerifyScheduleExpr,
		RestoreDrillDays:      *p.RestoreDrillDays,
		FailureAlertThreshold: *p.FailureAlertThreshold,
		Enabled:               *p.Enabled,
		CreatedBy:             c.Caller.User,
		CreatedAt:             nowUnix,
		UpdatedAt:             nowUnix,
	}
	if err := dbackup.ValidatePolicy(pol); err != nil {
		return nil, err
	}

	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		tg, ok, err := r.GetBackupTarget(pol.TargetID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "backup target %q not found", pol.TargetID)
		}
		others, err := r.ListBackupPoliciesByTarget(pol.TargetID)
		if err != nil {
			return err
		}
		otherKinds := make([]dbackup.SourceKind, len(others))
		for i, o := range others {
			otherKinds[i] = o.SourceKind
		}
		if err := dbackup.ValidatePolicyTargetOwnership(pol, tg); err != nil {
			return err
		}
		if err := dbackup.ValidateTargetSharing(tg.TransferMode, pol.SourceKind, otherKinds); err != nil {
			return err
		}
		if pol.Enabled {
			if err := checkEnablePrereqs(r, pol, tg); err != nil {
				return err
			}
			nxt, err := computeNext(pol.ScheduleExpr, pol.Timezone, now)
			if err != nil {
				return err
			}
			pol.NextRunAt = &nxt
			if pol.VerifyScheduleExpr != nil && strings.TrimSpace(*pol.VerifyScheduleExpr) != "" {
				nv, err := computeNext(*pol.VerifyScheduleExpr, pol.Timezone, now)
				if err != nil {
					return err
				}
				pol.NextVerifyAt = &nv
			}
		}
		module.Crashpoint("ctl.backup:before-commit")
		return r.InsertBackupPolicy(pol)
	}); err != nil {
		return nil, err
	}
	module.Crashpoint("ctl.backup:after")
	m.reconcileActivation(ctx)
	return policyToAPI(pol), nil
}

func (m *Module) policyUpdate(c module.TypedCall[api.BackupPolicyUpdateParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	if p.Enabled == nil || p.RestoreDrillDays == nil || p.FailureAlertThreshold == nil {
		return nil, fault.New(fault.Invalid, "enabled, restore_drill_days, and failure_alert_threshold are required")
	}
	now := m.Clock.Now()
	nowUnix := now.Unix()
	var (
		pol         dbackup.Policy
		oldTargetID string
	)
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		cur, ok, err := r.GetBackupPolicy(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "backup policy %q not found", p.ID)
		}
		oldTargetID = cur.TargetID
		if cur.TargetID != p.TargetID {
			cur.ChainHeadSHA256 = ""
			cur.ChainAnchorSHA256 = ""
		}
		cur.Name = strings.TrimSpace(p.Name)
		cur.SourceSpecJSON = string(p.SourceSpec)
		cur.TargetID = p.TargetID
		cur.ScheduleExpr = p.ScheduleExpr
		cur.Timezone = p.Timezone
		cur.MisfirePolicy = dbackup.MisfirePolicy(p.MisfirePolicy)
		cur.RetentionJSON = string(p.Retention)
		cur.VerifyScheduleExpr = p.VerifyScheduleExpr
		cur.RestoreDrillDays = *p.RestoreDrillDays
		cur.FailureAlertThreshold = *p.FailureAlertThreshold
		cur.Enabled = *p.Enabled
		cur.UpdatedAt = nowUnix
		if err := dbackup.ValidatePolicy(cur); err != nil {
			return err
		}
		tg, ok, err := r.GetBackupTarget(cur.TargetID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "backup target %q not found", cur.TargetID)
		}
		others, err := r.ListBackupPoliciesByTarget(cur.TargetID)
		if err != nil {
			return err
		}
		var otherKinds []dbackup.SourceKind
		for _, o := range others {
			if o.ID != cur.ID {
				otherKinds = append(otherKinds, o.SourceKind)
			}
		}
		if err := dbackup.ValidatePolicyTargetOwnership(cur, tg); err != nil {
			return err
		}
		if err := dbackup.ValidateTargetSharing(tg.TransferMode, cur.SourceKind, otherKinds); err != nil {
			return err
		}
		if cur.Enabled {
			if err := checkEnablePrereqs(r, cur, tg); err != nil {
				return err
			}
			nxt, err := computeNext(cur.ScheduleExpr, cur.Timezone, now)
			if err != nil {
				return err
			}
			cur.NextRunAt = &nxt
			if cur.VerifyScheduleExpr != nil && strings.TrimSpace(*cur.VerifyScheduleExpr) != "" {
				nv, err := computeNext(*cur.VerifyScheduleExpr, cur.Timezone, now)
				if err != nil {
					return err
				}
				cur.NextVerifyAt = &nv
			} else {
				cur.NextVerifyAt = nil
			}
		} else {
			cur.NextRunAt = nil
			cur.NextVerifyAt = nil
		}
		pol = cur
		return r.UpdateBackupPolicy(cur)
	}); err != nil {
		return nil, err
	}
	if !pol.Enabled {
		m.resolvePolicyAlerts(ctx, pol.ID, pol.TargetID)
	}
	if oldTargetID != "" && oldTargetID != pol.TargetID && !m.hasEnabledBoundPolicy(ctx, oldTargetID) {
		m.resolveTargetAlerts(ctx, oldTargetID, false)
	}
	m.reconcileActivation(ctx)
	return policyToAPI(pol), nil
}

func (m *Module) policyEnable(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	return m.setPolicyEnabled(ctx, c.Params.ID, true)
}

func (m *Module) policyDisable(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	return m.setPolicyEnabled(ctx, c.Params.ID, false)
}

func (m *Module) setPolicyEnabled(ctx context.Context, id string, enabled bool) (any, error) {
	now := m.Clock.Now()
	nowUnix := now.Unix()
	var pol dbackup.Policy
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		cur, ok, err := r.GetBackupPolicy(id)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "backup policy %q not found", id)
		}
		var nextRun, nextVerify *int64
		if enabled {
			tg, ok, err := r.GetBackupTarget(cur.TargetID)
			if err != nil {
				return err
			}
			if !ok {
				return fault.New(fault.NotFound, "backup target %q not found", cur.TargetID)
			}
			if err := checkEnablePrereqs(r, cur, tg); err != nil {
				return err
			}
			nxt, err := computeNext(cur.ScheduleExpr, cur.Timezone, now)
			if err != nil {
				return err
			}
			nextRun = &nxt
			if cur.VerifyScheduleExpr != nil && strings.TrimSpace(*cur.VerifyScheduleExpr) != "" {
				nv, err := computeNext(*cur.VerifyScheduleExpr, cur.Timezone, now)
				if err != nil {
					return err
				}
				nextVerify = &nv
			}
		}
		if err := r.SetBackupPolicyEnabled(id, enabled, nextRun, nextVerify, nowUnix); err != nil {
			return err
		}
		cur.Enabled = enabled
		cur.NextRunAt = nextRun
		cur.NextVerifyAt = nextVerify
		cur.UpdatedAt = nowUnix
		pol = cur
		return nil
	}); err != nil {
		return nil, err
	}
	if !enabled {
		m.resolvePolicyAlerts(ctx, pol.ID, pol.TargetID)
	}
	m.reconcileActivation(ctx)
	return policyToAPI(pol), nil
}

func checkEnablePrereqs(r port.BackupRepo, pol dbackup.Policy, tg dbackup.Target) error {
	if err := dbackup.ValidateTarget(tg); err != nil {
		return err
	}
	if err := dbackup.ValidatePolicyTargetOwnership(pol, tg); err != nil {
		return err
	}
	if pol.SourceKind == dbackup.SourceHubControl {
		if _, ok, err := r.ActiveRecoveryKey(); err != nil {
			return err
		} else if !ok {
			return fault.New(fault.Conflict, "cannot enable hub_control policy before initializing a recovery key")
		}
	} else if len(tg.TargetKeySealed) == 0 {
		return fault.New(fault.Conflict, "service policy requires target with target_key_sealed")
	}
	return nil
}

func (m *Module) policyDelete(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var targetID string
	_ = m.Store.Read(ctx, func(r port.BackupRepo) error {
		if cur, ok, err := r.GetBackupPolicy(p.ID); err == nil && ok {
			targetID = cur.TargetID
		}
		return nil
	})
	module.Crashpoint("ctl.backup:before-commit")
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		return r.DeleteBackupPolicy(p.ID)
	}); err != nil {
		return nil, err
	}
	module.Crashpoint("ctl.backup:after")
	m.resolvePolicyAlerts(ctx, p.ID, targetID)
	m.reconcileActivation(ctx)
	return api.OpResult{}, nil
}

func (m *Module) policyPreview(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var pol dbackup.Policy
	var snaps []dbackup.Snapshot
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var ok bool
		var err error
		pol, ok, err = r.GetBackupPolicy(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "backup policy %q not found", p.ID)
		}
		snaps, err = r.ListBackupSnapshots(p.ID, false)
		return err
	}); err != nil {
		return nil, err
	}
	loc, err := time.LoadLocation(pol.Timezone)
	if err != nil {
		return nil, err
	}
	sp, err := schedule.Parse(pol.ScheduleExpr)
	if err != nil {
		return nil, err
	}
	cur := m.Clock.Now().In(loc)
	nextRuns := make([]int64, 0, 5)
	for range 5 {
		nxt, err := sp.Next(cur, loc)
		if err != nil {
			break
		}
		nextRuns = append(nextRuns, nxt.UTC().Unix())
		cur = nxt
	}
	retPol, err := dbackup.ParseRetentionPolicy(pol.RetentionJSON)
	if err != nil {
		return nil, err
	}
	dec, err := dbackup.Evaluate(snaps, m.Clock.Now(), retPol, loc)
	if err != nil {
		return nil, err
	}
	keepIDs := make([]string, 0, len(dec.Keep))
	for _, k := range dec.Keep {
		keepIDs = append(keepIDs, k.ID)
	}
	delIDs := make([]string, 0, len(dec.Delete))
	for _, d := range dec.Delete {
		delIDs = append(delIDs, d.ID)
	}
	return api.BackupPolicyPreviewResult{
		PolicyID:  pol.ID,
		NextRuns:  nextRuns,
		KeepIDs:   keepIDs,
		DeleteIDs: delIDs,
		AnchorID:  dec.Anchor,
	}, nil
}

func (m *Module) runStart(c module.TypedCall[api.BackupRunStartParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var pol dbackup.Policy
	var tg dbackup.Target
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var ok bool
		var err error
		pol, ok, err = r.GetBackupPolicy(p.PolicyID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "backup policy %q not found", p.PolicyID)
		}
		tg, ok, err = r.GetBackupTarget(pol.TargetID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "backup target %q not found", pol.TargetID)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	run, err := m.startPolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil)
	if err != nil {
		return nil, err
	}
	return runToAPI(run), nil
}

func (m *Module) runCancel(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var updated bool
	module.Crashpoint("ctl.backup:before-commit")
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		var err error
		updated, err = r.RequestBackupRunCancel(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	module.Crashpoint("ctl.backup:after")
	if !updated {
		return nil, fault.New(fault.Conflict, "backup run %q is not active", p.ID)
	}
	m.spokes.cancelRun(p.ID)
	return api.OpResult{}, nil
}

func (m *Module) runList(c module.TypedCall[api.BackupRunListParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var runs []dbackup.Run
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		runs, err = r.ListBackupRuns(p.PolicyID, p.Limit)
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]api.BackupRunInfo, 0, len(runs))
	for _, r := range runs {
		out = append(out, runToAPI(r))
	}
	return api.BackupRunListResult{Runs: out}, nil
}

func (m *Module) runShow(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var run dbackup.Run
	var ok bool
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		run, ok, err = r.GetBackupRun(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.New(fault.NotFound, "backup run %q not found", p.ID)
	}
	return runToAPI(run), nil
}

func (m *Module) snapshotList(c module.TypedCall[api.BackupSnapshotListParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var snaps []dbackup.Snapshot
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		snaps, err = r.ListBackupSnapshots(p.PolicyID, p.IncludeDeleted)
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]api.BackupSnapshotInfo, 0, len(snaps))
	for _, s := range snaps {
		out = append(out, snapshotToAPI(s))
	}
	return api.BackupSnapshotListResult{Snapshots: out}, nil
}

func (m *Module) snapshotShow(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var s dbackup.Snapshot
	var ok bool
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		s, ok, err = r.GetBackupSnapshot(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.New(fault.NotFound, "backup snapshot %q not found", p.ID)
	}
	return snapshotToAPI(s), nil
}

func (m *Module) snapshotVerify(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	snap, err := m.verifySnapshotIntegrity(ctx, p.ID)
	if err != nil {
		return snapshotToAPI(snap), err
	}
	return snapshotToAPI(snap), nil
}

func (m *Module) snapshotPin(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	return m.setSnapshotPin(ctx, c.Params.ID, true)
}

func (m *Module) snapshotUnpin(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	return m.setSnapshotPin(ctx, c.Params.ID, false)
}

func (m *Module) setSnapshotPin(ctx context.Context, id string, pinned bool) (any, error) {
	var snap dbackup.Snapshot
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		if err := r.SetBackupSnapshotPinned(id, pinned); err != nil {
			return err
		}
		var err error
		snap, _, err = r.GetBackupSnapshot(id)
		return err
	}); err != nil {
		return nil, err
	}
	return snapshotToAPI(snap), nil
}

func (m *Module) snapshotDelete(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var snap dbackup.Snapshot
	var pol dbackup.Policy
	var polOK bool
	var tg dbackup.Target
	var instID string
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var ok bool
		var err error
		snap, ok, err = r.GetBackupSnapshot(p.ID)
		if err != nil {
			return err
		}
		if !ok || snap.DeletedAt != nil {
			return fault.New(fault.NotFound, "backup snapshot %q not found", p.ID)
		}
		if snap.Pinned {
			return fault.New(fault.Conflict, "pinned snapshot %q cannot be deleted until unpinned", p.ID)
		}
		pol, polOK, err = r.GetBackupPolicy(snap.PolicyID)
		if err != nil {
			return err
		}
		tg, ok, err = r.GetBackupTarget(snap.TargetID)
		if err != nil || !ok {
			return fault.New(fault.NotFound, "backup target %q not found", snap.TargetID)
		}
		instID, err = r.InstallationID()
		return err
	}); err != nil {
		return nil, err
	}
	var scope hubAccessScope = scopeProbe{}
	if polOK {
		scope = scopePolicy{pol: pol}
	}
	cap, err := m.authorizeHubTarget(tg, scope)
	if err != nil {
		return nil, err
	}
	prefix, err := dbackup.TargetPrefix(tg)
	if err != nil {
		return nil, err
	}
	store, err := m.openTargetStore(ctx, cap)
	if err != nil {
		return nil, err
	}
	if err := m.deleteSnapshotAtomic(ctx, store, snap, prefix, instID, "manual"); err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

func (m *Module) snapshotDrillReport(c module.TypedCall[api.BackupSnapshotDrillReportParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	next := dbackup.VerifyFailed
	if p.Passed {
		next = dbackup.VerifyRestore
	}
	var snap dbackup.Snapshot
	now := m.Clock.Now().Unix()
	var pol dbackup.Policy
	var tg dbackup.Target
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		cur, ok, err := r.GetBackupSnapshot(p.ID)
		if err != nil {
			return err
		}
		if !ok || cur.DeletedAt != nil {
			return fault.New(fault.NotFound, "backup snapshot %q not found", p.ID)
		}
		updated, err := r.TransitionBackupSnapshotVerify(p.ID, next, now)
		if err != nil {
			return err
		}
		if !updated {
			return fault.New(fault.Conflict, "snapshot %q cannot transition verify_state from %s to %s", p.ID, cur.VerifyState, next)
		}
		pol, _, _ = r.GetBackupPolicy(cur.PolicyID)
		tg, _, _ = r.GetBackupTarget(cur.TargetID)
		cur.VerifyState = next
		cur.VerifiedAt = &now
		snap = cur
		return nil
	}); err != nil {
		return nil, err
	}
	if p.Passed {
		m.resolveRestoreDrillOverdue(ctx, snap.PolicyID)
		m.resolveVerifyFailed(ctx, snap.PolicyID)
		m.recordAudit(ctx, c.Caller.User, "api", "backup.snapshot.drill_report", snap.ID, "ok", "",
			formatAuditDetail("policy=%s passed=true", snap.PolicyID))
	} else {
		m.emitVerifyFailed(ctx, pol, tg, snap.ID, fault.New(fault.Invalid, "restore drill failed: %s", p.Detail))
		m.recordAudit(ctx, c.Caller.User, "api", "backup.snapshot.drill_report", snap.ID, "error", "drill_failed",
			formatAuditDetail("policy=%s passed=false detail=%s", snap.PolicyID, p.Detail))
	}
	return snapshotToAPI(snap), nil
}

func targetToAPI(tg dbackup.Target) api.BackupTargetInfo {
	return api.BackupTargetInfo{
		ID:                tg.ID,
		Name:              tg.Name,
		Kind:              string(tg.Kind),
		NodeID:            tg.NodeID,
		Config:            json.RawMessage(tg.ConfigJSON),
		SecretSet:         len(tg.SecretSealed) > 0,
		TargetKeySet:      len(tg.TargetKeySealed) > 0,
		TransferMode:      string(tg.TransferMode),
		NetworkScope:      string(tg.NetworkScope),
		ConditionalCreate: string(tg.ConditionalCreate),
		RetentionLock:     json.RawMessage(tg.RetentionLockJSON),
		Enabled:           tg.Enabled,
		ProbeState:        string(tg.ProbeState),
		ProbeDetail:       tg.ProbeDetail,
		ProbedAt:          tg.ProbedAt,
		CreatedBy:         tg.CreatedBy,
		CreatedAt:         tg.CreatedAt,
		UpdatedAt:         tg.UpdatedAt,
	}
}

func policyToAPI(p dbackup.Policy) api.BackupPolicyInfo {
	return api.BackupPolicyInfo{
		ID:                    p.ID,
		Name:                  p.Name,
		SourceKind:            string(p.SourceKind),
		NodeID:                p.NodeID,
		SourceSpec:            json.RawMessage(p.SourceSpecJSON),
		TargetID:              p.TargetID,
		ScheduleExpr:          p.ScheduleExpr,
		Timezone:              p.Timezone,
		MisfirePolicy:         string(p.MisfirePolicy),
		Retention:             json.RawMessage(p.RetentionJSON),
		VerifyScheduleExpr:    p.VerifyScheduleExpr,
		RestoreDrillDays:      p.RestoreDrillDays,
		FailureAlertThreshold: p.FailureAlertThreshold,
		Enabled:               p.Enabled,
		NextRunAt:             p.NextRunAt,
		NextVerifyAt:          p.NextVerifyAt,
		LastRunAt:             p.LastRunAt,
		ConsecutiveFailures:   p.ConsecutiveFailures,
		ChainHeadSHA256:       p.ChainHeadSHA256,
		CreatedBy:             p.CreatedBy,
		CreatedAt:             p.CreatedAt,
		UpdatedAt:             p.UpdatedAt,
	}
}

func runToAPI(r dbackup.Run) api.BackupRunInfo {
	return api.BackupRunInfo{
		ID:              r.ID,
		PolicyID:        r.PolicyID,
		PolicyName:      r.PolicyName,
		NodeID:          r.NodeID,
		TriggerKind:     string(r.TriggerKind),
		ScheduledFor:    r.ScheduledFor,
		State:           string(r.State),
		CancelRequested: r.CancelRequested,
		StartedAt:       r.StartedAt,
		FinishedAt:      r.FinishedAt,
		BytesWritten:    r.BytesWritten,
		ErrorCode:       r.ErrorCode,
		ErrorDetail:     r.ErrorDetail,
		CreatedAt:       r.CreatedAt,
	}
}

func snapshotToAPI(s dbackup.Snapshot) api.BackupSnapshotInfo {
	return api.BackupSnapshotInfo{
		ID:                 s.ID,
		PolicyID:           s.PolicyID,
		TargetID:           s.TargetID,
		RunID:              s.RunID,
		ObjectKey:          s.ObjectKey,
		ManifestKey:        s.ManifestKey,
		ManifestSHA256:     s.ManifestSHA256,
		PrevManifestSHA256: s.PrevManifestSHA256,
		CiphertextSHA256:   s.CiphertextSHA256,
		CiphertextBytes:    s.CiphertextBytes,
		EnvelopeKind:       string(s.EnvelopeKind),
		RecoveryKeyFP:      s.RecoveryKeyFP,
		VerifyState:        string(s.VerifyState),
		VerifiedAt:         s.VerifiedAt,
		Pinned:             s.Pinned,
		CreatedAt:          s.CreatedAt,
		DeletedAt:          s.DeletedAt,
		TombstoneKey:       s.TombstoneKey,
	}
}

func fingerprintPub(pub []byte) string {
	buf := make([]byte, 0, len("aircreach-recovery-fp")+len(pub))
	buf = append(buf, "aircreach-recovery-fp"...)
	buf = append(buf, pub...)
	return sha256hex.Sum(buf)[:16]
}
