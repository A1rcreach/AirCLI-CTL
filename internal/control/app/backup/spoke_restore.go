package backup

import (
	"context"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func (m *Module) handleSpokeRestoreReport(entry *workEntry[restoreWork], rep port.BackupNodeReport) error {
	m.spokes.deleteWork(entry.id)
	// Every report for a restore is terminal: release the hard-timeout monitor
	// goroutine, which only exits on entry.ctx.Done(). cancelWork takes no lock
	// and context cancellation is idempotent, so racing the timeout path or the
	// caller's ctx.Done path is harmless.
	defer entry.cancelWork()

	if rep.Phase == "succeeded" {
		entry.finish(nil)
		return nil
	}
	err := fault.New(fault.Internal, "%s: %s", rep.ErrorCode, rep.ErrorDetail)
	entry.finish(err)
	return nil
}

// StartSpokeRestore dispatches a WorkBackupRestore to nodeID (and pushes the
// ciphertext stream over StreamBlob 0x05 when transfer_mode == "hub_relay"),
// returning the restore work ID and a channel that receives the restore outcome.
func (m *Module) StartSpokeRestore(ctx context.Context, snapshotID, serviceName string, mounts []string, remaps []dn.RestoreRemap, createJSON []byte) (string, <-chan error, error) {
	var snap dbackup.Snapshot
	var pol dbackup.Policy
	var tg dbackup.Target
	var instID string
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var ok bool
		var err error
		snap, ok, err = r.GetBackupSnapshot(snapshotID)
		if err != nil {
			return err
		}
		if !ok || snap.DeletedAt != nil {
			return fault.New(fault.NotFound, "backup snapshot %q not found", snapshotID)
		}
		pol, ok, err = r.GetBackupPolicy(snap.PolicyID)
		if err != nil || !ok {
			return fault.New(fault.NotFound, "backup policy %q not found", snap.PolicyID)
		}
		tg, ok, err = r.GetBackupTarget(snap.TargetID)
		if err != nil || !ok {
			return fault.New(fault.NotFound, "backup target %q not found", snap.TargetID)
		}
		instID, err = r.InstallationID()
		return err
	}); err != nil {
		return "", nil, err
	}
	if pol.NodeID == nil || *pol.NodeID == "" {
		return "", nil, fault.New(fault.Invalid, "snapshot %q does not belong to a spoke policy", snapshotID)
	}
	nodeID := *pol.NodeID
	if m.Relay != nil && !m.Relay.IsNodeOnline(nodeID) {
		return "", nil, fault.New(fault.ServiceFailed, "spoke node %q is offline", nodeID)
	}

	restoreID := m.IDs.New()
	relayToken := m.IDs.Token()
	if tg.TransferMode == dbackup.TransferHubRelay {
		if m.Relay == nil {
			return "", nil, fault.New(fault.Internal, "node stream relay not configured")
		}
		cap, err := m.authorizeHubTarget(tg, scopeHubRelay{})
		if err != nil {
			return "", nil, err
		}
		bs, err := m.openTargetStore(ctx, cap)
		if err != nil {
			return "", nil, err
		}
		rc, meta, err := bs.GetStream(ctx, snap.ObjectKey)
		if err != nil {
			return "", nil, err
		}
		defer rc.Close()
		size := meta.Size
		if size <= 0 {
			size = snap.CiphertextBytes
		}
		if _, _, err := m.Relay.PushRestoreBlob(ctx, nodeID, restoreID, relayToken, snap.CiphertextSHA256, size, rc); err != nil {
			return "", nil, err
		}
	}

	// Work context is rooted in the module baseContext so Module.Stop cancels it.
	// Caller cancellation is linked via AfterFunc so request-scoped aborts still
	// converge the registry and doneCh without a leaked watcher.
	parent := m.sched.baseContext()
	rctx, cancel := context.WithCancel(parent)
	var stopCaller func() bool
	if ctx != nil {
		stopCaller = context.AfterFunc(ctx, cancel)
	}
	if !m.trackInflightStart(restoreID, cancel) {
		cancel()
		if stopCaller != nil {
			stopCaller()
		}
		return "", nil, fault.New(fault.Conflict, "backup module is stopping")
	}

	entry := &workEntry[restoreWork]{
		id:        restoreID,
		nodeID:    nodeID,
		startedAt: m.Clock.Now(),
		ctx:       rctx,
		cancel:    cancel,
		doneCh:    make(chan error, 1),
		payload: restoreWork{
			snapshotID:     snap.ID,
			policy:         pol,
			target:         tg,
			objectKey:      snap.ObjectKey,
			ciphertextSHA:  snap.CiphertextSHA256,
			installationID: instID,
			serviceName:    serviceName,
			mounts:         mounts,
			remaps:         remaps,
			createJSON:     append([]byte(nil), createJSON...),
			relayToken:     relayToken,
		},
	}
	m.spokes.putWork(restoreID, entry)

	go func() {
		defer m.trackInflightEnd(restoreID)
		defer cancel()
		if stopCaller != nil {
			defer stopCaller()
		}
		hard := time.NewTimer(spokeWorkHardTimeout)
		defer hard.Stop()
		select {
		case <-entry.ctx.Done():
			// Stop, caller abort, or report-path cancelWork: remove registry entry
			// and unblock waiters. takeWork is exclusive with handleSpokeRestoreReport
			// and the Execute ctx.Done path; finishOnce makes double-finish safe.
			if cur, ok := m.spokes.takeWork(restoreID); ok {
				err := context.Canceled
				if ctx != nil && ctx.Err() != nil {
					err = ctx.Err()
				} else if entry.ctx.Err() != nil {
					err = entry.ctx.Err()
				}
				cur.finish(err)
			}
		case <-hard.C:
			if cur, ok := m.spokes.takeWork(restoreID); ok {
				cur.cancelWork()
				cur.finish(fault.New(fault.ServiceFailed, "spoke_timeout: spoke restore exceeded hard timeout"))
			}
		}
	}()

	return restoreID, entry.doneCh, nil
}
