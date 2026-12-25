package backup

import (
	"context"
	"errors"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
)

// targetService owns backup target CRUD and synchronous probing. It has no
// access to scheduler, spoke, or recovery-key concurrency domains.
type targetService struct {
	store                 port.UnitOfWork[port.BackupRepo]
	sealer                port.Sealer
	clock                 clock.Clock
	ids                   ids.IDs
	blobs                 port.BlobStoreFactory
	authorizeTarget       func(dbackup.Target, hubAccessScope) (hubTargetCap, error)
	openTarget            func(context.Context, hubTargetCap) (port.BlobStore, error)
	activation            func() dbackup.ActivationState
	hasEnabledBoundPolicy func(context.Context, string) bool
	recordAudit           func(ctx context.Context, actor, via, op, target, outcome, code, detail string)
	resolveTargetAlerts   func(ctx context.Context, targetID string, onlyUnreachable bool)
	emitTargetUnreachable func(ctx context.Context, tg dbackup.Target, active bool, detail string)
	resolveTargetUnreach  func(ctx context.Context, targetID string)
	reconcileActivation   func(context.Context)
}

func (s targetService) list(c module.TypedCall[api.Empty]) (any, error) {
	return readList(
		s.store,
		func(r port.BackupRepo, _ api.Empty) ([]dbackup.Target, error) { return r.ListBackupTargets() },
		targetToAPI,
		func(items []api.BackupTargetInfo) api.BackupTargetListResult {
			return api.BackupTargetListResult{Targets: items}
		},
	)(c)
}

func (s targetService) show(c module.TypedCall[api.BackupIDParams]) (any, error) {
	return readOne(s.store, "target", port.BackupRepo.GetBackupTarget, targetToAPI)(c)
}

func (s targetService) create(c module.TypedCall[api.BackupTargetCreateParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	if p.Enabled == nil {
		return nil, fault.New(fault.Invalid, "enabled is required")
	}
	now := s.clock.Now().Unix()
	id := s.ids.New()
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
		Enabled:           *p.Enabled,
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
		sealed, err := s.sealer.Seal(port.Binding{Table: "backup_targets", Row: id, Purpose: "backup-target-secret"}, p.Secret)
		if err != nil {
			return nil, err
		}
		tg.SecretSealed = sealed
	}
	// Persist the canonical encoding, not the client's raw subset (I-14).
	var err error
	if tg.ConfigJSON, err = dbackup.CanonicalTargetConfig(tg.Kind, tg.ConfigJSON); err != nil {
		return nil, err
	}
	if tg.RetentionLockJSON, err = dbackup.CanonicalRetentionLock(tg.RetentionLockJSON, tg.Kind); err != nil {
		return nil, err
	}

	if p.GenerateTargetKey {
		tk := s.ids.Secret(32)
		sealedTK, err := s.sealer.Seal(port.Binding{Table: "backup_targets", Row: id, Purpose: "backup-target-key"}, tk)
		clear(tk)
		if err != nil {
			return nil, err
		}
		tg.TargetKeySealed = sealedTK
	}

	module.Crashpoint("ctl.backup:before-commit")
	if err := s.store.Write(ctx, func(r port.BackupRepo) error {
		return r.InsertBackupTarget(tg)
	}); err != nil {
		return nil, err
	}
	module.Crashpoint("ctl.backup:after")
	if tg.NetworkScope == dbackup.NetworkPrivateAllowed {
		s.recordAudit(ctx, c.Caller.User, "api", "backup.target.private_allowed", tg.ID, "ok", "",
			formatAuditDetail("target=%s kind=%s network_scope=private_allowed", tg.Name, tg.Kind))
	}
	s.reconcileActivation(ctx)
	return targetToAPI(tg), nil
}

func (s targetService) update(c module.TypedCall[api.BackupTargetUpdateParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	if p.Enabled == nil {
		return nil, fault.New(fault.Invalid, "enabled is required")
	}
	if p.SecretAction != string(dbackup.SecretKeep) && p.SecretAction != string(dbackup.SecretReplace) {
		return nil, fault.New(fault.Invalid, "secret_action must be 'keep' or 'replace'")
	}

	// Read target kind first so secret validation and Sealer.Seal run outside SQLite write tx.
	var initial dbackup.Target
	var found bool
	if err := s.store.Read(ctx, func(r port.BackupRepo) error {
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
		newSealed, err = s.sealer.Seal(port.Binding{Table: "backup_targets", Row: initial.ID, Purpose: "backup-target-secret"}, p.Secret)
		if err != nil {
			return nil, err
		}
	}

	var updated dbackup.Target
	if err := s.store.Write(ctx, func(r port.BackupRepo) error {
		cur, ok, err := r.GetBackupTarget(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "backup target %q not found", p.ID)
		}
		// Compare canonical encodings so that a semantically identical but
		// differently spelled config (e.g. omitted prefix) does not reprobe.
		newConfig, err := dbackup.CanonicalTargetConfig(cur.Kind, string(p.Config))
		if err != nil {
			return err
		}
		newLock, err := dbackup.CanonicalRetentionLock(string(p.RetentionLock), cur.Kind)
		if err != nil {
			return err
		}
		needReprobe := cur.ConfigJSON != newConfig ||
			cur.NetworkScope != dbackup.NetworkScope(p.NetworkScope) ||
			cur.TransferMode != dbackup.TransferMode(p.TransferMode) ||
			cur.ConditionalCreate != dbackup.ConditionalCreate(p.ConditionalCreate) ||
			cur.RetentionLockJSON != newLock ||
			p.SecretAction == string(dbackup.SecretReplace)

		cur.Name = strings.TrimSpace(p.Name)
		cur.ConfigJSON = newConfig
		cur.TransferMode = dbackup.TransferMode(p.TransferMode)
		cur.NetworkScope = dbackup.NetworkScope(p.NetworkScope)
		cur.ConditionalCreate = dbackup.ConditionalCreate(p.ConditionalCreate)
		cur.RetentionLockJSON = newLock
		cur.Enabled = *p.Enabled
		cur.UpdatedAt = s.clock.Now().Unix()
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
		s.recordAudit(ctx, c.Caller.User, "api", "backup.target.private_allowed", updated.ID, "ok", "",
			formatAuditDetail("target=%s kind=%s network_scope=private_allowed", updated.Name, updated.Kind))
	}
	if !updated.Enabled {
		s.resolveTargetAlerts(ctx, updated.ID, true)
	}
	s.reconcileActivation(ctx)
	return targetToAPI(updated), nil
}

func (s targetService) delete(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	module.Crashpoint("ctl.backup:before-commit")
	if err := s.store.Write(ctx, func(r port.BackupRepo) error {
		return r.DeleteBackupTarget(p.ID)
	}); err != nil {
		return nil, err
	}
	module.Crashpoint("ctl.backup:after")
	s.resolveTargetAlerts(ctx, p.ID, false)
	s.reconcileActivation(ctx)
	return api.OpResult{}, nil
}

// probe is a pure synchronous RPC that NEVER wakes or activates the scheduler.
func (s targetService) probe(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var tg dbackup.Target
	var ok bool
	var bound []dbackup.Policy
	if err := s.store.Read(ctx, func(r port.BackupRepo) error {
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
	if s.blobs == nil {
		return nil, fault.New(fault.Internal, "blobstore factory not configured")
	}
	cap, err := s.authorizeTarget(tg, scopeProbe{bound: bound})
	if errors.Is(err, ErrSpokeLocalTarget) {
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	store, err := s.openTarget(ctx, cap)
	now := s.clock.Now().Unix()
	if err != nil {
		detail := redact.Line(err.Error())
		_ = s.store.Write(ctx, func(r port.BackupRepo) error {
			return r.UpdateBackupTargetProbe(tg.ID, dbackup.ProbeFailed, detail, now)
		})
		s.emitTargetUnreachable(ctx, tg, tg.Enabled && s.activation() == dbackup.ActivationActive && s.hasEnabledBoundPolicy(ctx, tg.ID), detail)
		return api.BackupTargetProbeResult{
			TargetID:   tg.ID,
			Reachable:  false,
			ProbeState: string(dbackup.ProbeFailed),
			Detail:     detail,
			ProbedAt:   now,
		}, nil
	}
	rep, perr := store.Probe(ctx)
	state := dbackup.ProbePassed
	detail := redact.Line(rep.Detail)
	if perr != nil {
		state = dbackup.ProbeFailed
		if detail == "" {
			detail = redact.Line(perr.Error())
		}
	}
	_ = s.store.Write(ctx, func(r port.BackupRepo) error {
		return r.UpdateBackupTargetProbe(tg.ID, state, detail, now)
	})
	if state == dbackup.ProbeFailed {
		s.emitTargetUnreachable(ctx, tg, tg.Enabled && s.activation() == dbackup.ActivationActive && s.hasEnabledBoundPolicy(ctx, tg.ID), detail)
	} else {
		s.resolveTargetUnreach(ctx, tg.ID)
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
