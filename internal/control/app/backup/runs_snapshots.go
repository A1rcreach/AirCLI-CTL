package backup

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

// runService owns backup run listing, inspection, manual starts, and cancellation.
type runService struct {
	store               port.UnitOfWork[port.BackupRepo]
	startPolicyRunAsync func(context.Context, dbackup.Policy, dbackup.Target, dbackup.TriggerKind, *int64) (dbackup.Run, error)
	cancelRun           func(runID string)
}

func (s runService) start(c module.TypedCall[api.BackupRunStartParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var pol dbackup.Policy
	var tg dbackup.Target
	if err := s.store.Read(ctx, func(r port.BackupRepo) error {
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
	run, err := s.startPolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil)
	if err != nil {
		return nil, err
	}
	return runToAPI(run), nil
}

func (s runService) cancel(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var updated bool
	module.Crashpoint("ctl.backup:before-commit")
	if err := s.store.Write(ctx, func(r port.BackupRepo) error {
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
	s.cancelRun(p.ID)
	return api.OpResult{}, nil
}

func (s runService) list(c module.TypedCall[api.BackupRunListParams]) (any, error) {
	return readList(
		s.store,
		func(r port.BackupRepo, p api.BackupRunListParams) ([]dbackup.Run, error) {
			return r.ListBackupRuns(p.PolicyID, p.Limit)
		},
		runToAPI,
		func(items []api.BackupRunInfo) api.BackupRunListResult {
			return api.BackupRunListResult{Runs: items}
		},
	)(c)
}

func (s runService) show(c module.TypedCall[api.BackupIDParams]) (any, error) {
	return readOne(s.store, "run", port.BackupRepo.GetBackupRun, runToAPI)(c)
}

// snapshotService owns snapshot listing, inspection, pinning, verification,
// deletion, and restore-drill reporting.
type snapshotService struct {
	store                   port.UnitOfWork[port.BackupRepo]
	clock                   clock.Clock
	verifyIntegrity         func(context.Context, string) (dbackup.Snapshot, error)
	authorizeTarget         func(dbackup.Target, hubAccessScope) (hubTargetCap, error)
	openTarget              func(context.Context, hubTargetCap) (port.BlobStore, error)
	deleteSnapshotAtomic    func(context.Context, port.BlobStore, dbackup.Snapshot, string, string, string) error
	resolveRestoreDrill     func(context.Context, string)
	resolveVerifyFailed     func(context.Context, string)
	emitVerifyFailed        func(context.Context, dbackup.Policy, dbackup.Target, string, error)
	recordAudit             func(ctx context.Context, actor, via, op, target, outcome, code, detail string)
}

func (s snapshotService) list(c module.TypedCall[api.BackupSnapshotListParams]) (any, error) {
	return readList(
		s.store,
		func(r port.BackupRepo, p api.BackupSnapshotListParams) ([]dbackup.Snapshot, error) {
			return r.ListBackupSnapshots(p.PolicyID, p.IncludeDeleted)
		},
		snapshotToAPI,
		func(items []api.BackupSnapshotInfo) api.BackupSnapshotListResult {
			return api.BackupSnapshotListResult{Snapshots: items}
		},
	)(c)
}

func (s snapshotService) show(c module.TypedCall[api.BackupIDParams]) (any, error) {
	return readOne(s.store, "snapshot", port.BackupRepo.GetBackupSnapshot, snapshotToAPI)(c)
}

func (s snapshotService) verify(c module.TypedCall[api.BackupIDParams]) (any, error) {
	snap, err := s.verifyIntegrity(c.Ctx, c.Params.ID)
	if err != nil {
		return snapshotToAPI(snap), err
	}
	return snapshotToAPI(snap), nil
}

func (s snapshotService) pin(c module.TypedCall[api.BackupIDParams]) (any, error) {
	return s.togglePin(true)(c)
}

func (s snapshotService) unpin(c module.TypedCall[api.BackupIDParams]) (any, error) {
	return s.togglePin(false)(c)
}

func (s snapshotService) togglePin(pinned bool) func(module.TypedCall[api.BackupIDParams]) (any, error) {
	return writeTransition(
		s.store,
		func(r port.BackupRepo, id string) (dbackup.Snapshot, error) {
			if err := r.SetBackupSnapshotPinned(id, pinned); err != nil {
				return dbackup.Snapshot{}, err
			}
			snap, _, err := r.GetBackupSnapshot(id)
			return snap, err
		},
		snapshotToAPI,
	)
}

func (s snapshotService) delete(c module.TypedCall[api.BackupIDParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	var snap dbackup.Snapshot
	var pol dbackup.Policy
	var polOK bool
	var tg dbackup.Target
	var instID string
	if err := s.store.Read(ctx, func(r port.BackupRepo) error {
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
	cap, err := s.authorizeTarget(tg, scope)
	if err != nil {
		return nil, err
	}
	prefix, err := dbackup.TargetPrefix(tg)
	if err != nil {
		return nil, err
	}
	store, err := s.openTarget(ctx, cap)
	if err != nil {
		return nil, err
	}
	if err := s.deleteSnapshotAtomic(ctx, store, snap, prefix, instID, "manual"); err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

func (s snapshotService) drillReport(c module.TypedCall[api.BackupSnapshotDrillReportParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	next := dbackup.VerifyFailed
	if p.Passed {
		next = dbackup.VerifyRestore
	}
	var snap dbackup.Snapshot
	now := s.clock.Now().Unix()
	var pol dbackup.Policy
	var tg dbackup.Target
	if err := s.store.Write(ctx, func(r port.BackupRepo) error {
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
		s.resolveRestoreDrill(ctx, snap.PolicyID)
		s.resolveVerifyFailed(ctx, snap.PolicyID)
		s.recordAudit(ctx, c.Caller.User, "api", "backup.snapshot.drill_report", snap.ID, "ok", "",
			formatAuditDetail("policy=%s passed=true", snap.PolicyID))
	} else {
		s.emitVerifyFailed(ctx, pol, tg, snap.ID, fault.New(fault.Invalid, "restore drill failed: %s", p.Detail))
		s.recordAudit(ctx, c.Caller.User, "api", "backup.snapshot.drill_report", snap.ID, "error", "drill_failed",
			formatAuditDetail("policy=%s passed=false detail=%s", snap.PolicyID, p.Detail))
	}
	return snapshotToAPI(snap), nil
}
