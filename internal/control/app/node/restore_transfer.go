package node

import (
	"context"
	"fmt"
	"io"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// RelayRestore streams an archive from job.SourceNodeID to job.TargetNodeID
// over StreamBlob (0x05) without buffering the archive in Hub memory or SQLite,
// then marks the target as staged (awaiting service.restore confirm).
func (m *Module) RelayRestore(ctx context.Context, jobID string) error {
	var j dn.RestoreJob
	var claimed bool
	if err := m.Store.Write(ctx, func(r Repo) error {
		cur, ok, err := r.RestoreGet(jobID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "restore", "name": fmt.Sprint(jobID)}, "restore %s not found", jobID)
		}
		if terminal(cur.Phase) || cur.Phase != dn.PhasePrepared {
			return nil
		}
		cur.Phase = dn.PhaseCommitting
		cur.UpdatedAt = m.now()
		if err := r.RestorePut(cur); err != nil {
			return err
		}
		j = cur
		claimed = true
		return nil
	}); err != nil {
		return err
	}
	if !claimed {
		return nil
	}

	router := m.Router()
	pr, pw := io.Pipe()
	fetchErrCh := make(chan error, 1)
	go func() {
		_, err := router.FetchArchive(ctx, j.SourceNodeID, BlobHeader{
			Op:            "fetch_archive",
			JobID:         j.ID,
			Service:       j.ServiceName,
			Archive:       j.Archive,
			ContentSHA256: j.ContentSHA256,
		}, pw)
		_ = pw.CloseWithError(err)
		fetchErrCh <- err
	}()

	ack, stageErr := router.TransferBlob(ctx, j.TargetNodeID, BlobHeader{
		Op:            "stage_restore",
		JobID:         j.ID,
		Service:       j.ServiceName,
		Archive:       j.Archive,
		Size:          -1,
		ContentSHA256: j.ContentSHA256,
		Remaps:        j.Remaps,
	}, pr)
	_ = pr.Close()
	fetchErr := <-fetchErrCh

	var transferErr error
	switch {
	case fetchErr != nil:
		transferErr = fetchErr
	case stageErr != nil:
		transferErr = stageErr
	case !ack.OK:
		transferErr = fault.User(fault.Internal, "err.detail.node.stage_restore", nil, "stage restore: %s", ack.Error)
	}

	now := m.now()
	return m.Store.Write(context.WithoutCancel(ctx), func(r Repo) error {
		cur, ok, err := r.RestoreGet(jobID)
		if err != nil || !ok || terminal(cur.Phase) {
			return err
		}
		if transferErr != nil {
			cur.TargetResults = dn.UpsertTargetResult(cur.TargetResults, dn.TargetResult{
				NodeID: cur.TargetNodeID, Phase: dn.TargetFailed, Error: transferErr.Error(), UpdatedAt: now,
			})
			cur.Phase = dn.PhaseFailed
			cur.Error = transferErr.Error()
			cur.UpdatedAt = now
			return r.RestorePut(cur)
		}
		cur.TargetResults = dn.UpsertTargetResult(cur.TargetResults, dn.TargetResult{
			NodeID: cur.TargetNodeID, Phase: dn.TargetStaged, UpdatedAt: now,
		})
		cur.Phase = dn.PhaseCommitting
		cur.Error = ""
		cur.PayloadJSON = ""
		cur.UpdatedAt = now
		return r.RestorePut(cur)
	})
}

// onRestoreConfirmReport records admin service.restore (with staged remaps sidecar)
// on the target. Success → applied / maybe succeeded. Failure keeps staged so the
// admin can retry; archive and remaps sidecar remain on the target.
func (m *Module) onRestoreConfirmReport(r Repo, j dn.RestoreJob, p *api.NodeWorkReportParams, now int64) error {
	if terminal(j.Phase) {
		return nil
	}
	if p.NodeID != j.TargetNodeID {
		return fault.User(fault.Denied, "err.detail.node.confirm_node_id_restore_target", nil, "confirm node_id is not the restore target")
	}
	var cur dn.TargetPhase
	for _, tr := range j.TargetResults {
		if tr.NodeID == p.NodeID {
			cur = tr.Phase
			break
		}
	}
	if cur != dn.TargetStaged {
		if cur == dn.TargetApplied {
			return nil
		}
		return fault.User(fault.Conflict, "err.detail.node.restore_target_staged_confirm", nil, "restore target is not staged for confirm")
	}
	if !p.OK {
		j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{
			NodeID: p.NodeID, Phase: dn.TargetStaged, Error: p.Error, UpdatedAt: now,
		})
		j.Phase = dn.PhaseCommitting
		j.Error = p.Error
		if j.Error == "" {
			j.Error = "restore confirm failed"
		}
		j.UpdatedAt = now
		return r.RestorePut(j)
	}
	j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{NodeID: p.NodeID, Phase: dn.TargetApplied, UpdatedAt: now})
	j.UpdatedAt = now
	j.Error = ""
	if dn.AllTargetsApplied([]string{j.TargetNodeID}, j.TargetResults) {
		j.Phase = dn.PhaseSucceeded
	} else {
		j.Phase = dn.PhaseCommitting
	}
	return r.RestorePut(j)
}

// onRestoreAbortReport records that the target removed staged archive/sidecar after cancel.
func (m *Module) onRestoreAbortReport(r Repo, j dn.RestoreJob, p *api.NodeWorkReportParams, now int64) error {
	if j.Phase != dn.PhaseCancelled {
		if terminal(j.Phase) {
			return nil
		}
		return fault.User(fault.Conflict, "err.detail.node.restore_is_not_cancelled", nil, "restore is not cancelled")
	}
	if p.NodeID != j.TargetNodeID {
		return fault.User(fault.Denied, "err.detail.node.abort_node_id_restore_target", nil, "abort node_id is not the restore target")
	}
	if !p.OK {
		j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{
			NodeID: p.NodeID, Phase: dn.TargetStaged, Error: p.Error, UpdatedAt: now,
		})
		j.UpdatedAt = now
		return r.RestorePut(j)
	}
	j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{
		NodeID: p.NodeID, Phase: dn.TargetFailed, Error: "cancelled", UpdatedAt: now,
	})
	j.UpdatedAt = now
	return r.RestorePut(j)
}
