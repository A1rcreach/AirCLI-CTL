package backup

import (
	"context"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/schedule"
)

// policyService owns backup policy CRUD, enable/disable transitions, and
// schedule/retention previews. It has no access to blobs, sealer, spokes, or
// recovery-key ceremony state.
type policyService struct {
	store                 port.UnitOfWork[port.BackupRepo]
	clock                 clock.Clock
	ids                   ids.IDs
	hasEnabledBoundPolicy func(context.Context, string) bool
	resolvePolicyAlerts   func(ctx context.Context, policyID, targetID string)
	resolveTargetAlerts   func(ctx context.Context, targetID string, onlyUnreachable bool)
	reconcileActivation   func(context.Context)
}

func (s policyService) list(c module.TypedCall[api.Empty]) (any, error) {
	return readList(
		s.store,
		func(r port.BackupRepo, _ api.Empty) ([]dbackup.Policy, error) { return r.ListBackupPolicies() },
		policyToAPI,
		func(items []api.BackupPolicyInfo) api.BackupPolicyListResult {
			return api.BackupPolicyListResult{Policies: items}
		},
	)(c)
}

func (s policyService) show(c module.TypedCall[api.BackupIDParams]) (any, error) {
	return readOne(s.store, "policy", port.BackupRepo.GetBackupPolicy, policyToAPI)(c)
}

func (s policyService) create(c module.TypedCall[api.BackupPolicyCreateParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	if p.Enabled == nil || p.RestoreDrillDays == nil || p.FailureAlertThreshold == nil {
		return nil, fault.New(fault.Invalid, "enabled, restore_drill_days, and failure_alert_threshold are required")
	}
	now := s.clock.Now()
	nowUnix := now.Unix()
	pol := dbackup.Policy{
		ID:                    s.ids.New(),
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
	// Persist canonical encodings so omitted optional fields are stored explicitly (I-14).
	var err error
	if pol.RetentionJSON, err = dbackup.CanonicalRetentionPolicy(pol.RetentionJSON); err != nil {
		return nil, err
	}
	if pol.SourceSpecJSON, err = dbackup.CanonicalSourceSpec(pol.SourceKind, pol.SourceSpecJSON); err != nil {
		return nil, err
	}

	if err := s.store.Write(ctx, func(r port.BackupRepo) error {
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
	s.reconcileActivation(ctx)
	return policyToAPI(pol), nil
}

func (s policyService) update(c module.TypedCall[api.BackupPolicyUpdateParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	if p.Enabled == nil || p.RestoreDrillDays == nil || p.FailureAlertThreshold == nil {
		return nil, fault.New(fault.Invalid, "enabled, restore_drill_days, and failure_alert_threshold are required")
	}
	now := s.clock.Now()
	nowUnix := now.Unix()
	var (
		pol         dbackup.Policy
		oldTargetID string
	)
	if err := s.store.Write(ctx, func(r port.BackupRepo) error {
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
		// Persist canonical encodings so omitted optional fields are stored explicitly (I-14).
		if cur.RetentionJSON, err = dbackup.CanonicalRetentionPolicy(cur.RetentionJSON); err != nil {
			return err
		}
		if cur.SourceSpecJSON, err = dbackup.CanonicalSourceSpec(cur.SourceKind, cur.SourceSpecJSON); err != nil {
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
		s.resolvePolicyAlerts(ctx, pol.ID, pol.TargetID)
	}
	if oldTargetID != "" && oldTargetID != pol.TargetID && !s.hasEnabledBoundPolicy(ctx, oldTargetID) {
		s.resolveTargetAlerts(ctx, oldTargetID, false)
	}
	s.reconcileActivation(ctx)
	return policyToAPI(pol), nil
}

func (s policyService) enable(c module.TypedCall[api.BackupIDParams]) (any, error) {
	return s.toggle(true)(c)
}

func (s policyService) disable(c module.TypedCall[api.BackupIDParams]) (any, error) {
	return s.toggle(false)(c)
}

func (s policyService) toggle(enabled bool) func(module.TypedCall[api.BackupIDParams]) (any, error) {
	return writeTransition(
		s.store,
		func(r port.BackupRepo, id string) (dbackup.Policy, error) {
			now := s.clock.Now()
			nowUnix := now.Unix()
			cur, ok, err := r.GetBackupPolicy(id)
			if err != nil {
				return dbackup.Policy{}, err
			}
			if !ok {
				return dbackup.Policy{}, fault.New(fault.NotFound, "backup policy %q not found", id)
			}
			var nextRun, nextVerify *int64
			if enabled {
				tg, ok, err := r.GetBackupTarget(cur.TargetID)
				if err != nil {
					return dbackup.Policy{}, err
				}
				if !ok {
					return dbackup.Policy{}, fault.New(fault.NotFound, "backup target %q not found", cur.TargetID)
				}
				if err := checkEnablePrereqs(r, cur, tg); err != nil {
					return dbackup.Policy{}, err
				}
				nxt, err := computeNext(cur.ScheduleExpr, cur.Timezone, now)
				if err != nil {
					return dbackup.Policy{}, err
				}
				nextRun = &nxt
				if cur.VerifyScheduleExpr != nil && strings.TrimSpace(*cur.VerifyScheduleExpr) != "" {
					nv, err := computeNext(*cur.VerifyScheduleExpr, cur.Timezone, now)
					if err != nil {
						return dbackup.Policy{}, err
					}
					nextVerify = &nv
				}
			}
			if err := r.SetBackupPolicyEnabled(id, enabled, nextRun, nextVerify, nowUnix); err != nil {
				return dbackup.Policy{}, err
			}
			cur.Enabled = enabled
			cur.NextRunAt = nextRun
			cur.NextVerifyAt = nextVerify
			cur.UpdatedAt = nowUnix
			return cur, nil
		},
		policyToAPI,
		func(ctx context.Context, pol dbackup.Policy) {
			if !enabled {
				s.resolvePolicyAlerts(ctx, pol.ID, pol.TargetID)
			}
			s.reconcileActivation(ctx)
		},
	)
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

func (s policyService) delete(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var targetID string
	_ = s.store.Read(ctx, func(r port.BackupRepo) error {
		if cur, ok, err := r.GetBackupPolicy(p.ID); err == nil && ok {
			targetID = cur.TargetID
		}
		return nil
	})
	module.Crashpoint("ctl.backup:before-commit")
	if err := s.store.Write(ctx, func(r port.BackupRepo) error {
		return r.DeleteBackupPolicy(p.ID)
	}); err != nil {
		return nil, err
	}
	module.Crashpoint("ctl.backup:after")
	s.resolvePolicyAlerts(ctx, p.ID, targetID)
	s.reconcileActivation(ctx)
	return api.OpResult{}, nil
}

func (s policyService) preview(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var pol dbackup.Policy
	var snaps []dbackup.Snapshot
	if err := s.store.Read(ctx, func(r port.BackupRepo) error {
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
	cur := s.clock.Now().In(loc)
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
	dec, err := dbackup.Evaluate(snaps, s.clock.Now(), retPol, loc)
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
