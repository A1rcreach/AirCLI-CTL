package node

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/lease"
)

// SessionCall runs a node-session op after mTLS has authenticated nodeID.
// TLS is authorization; these ops stay Internal on the public table.
func (m *Module) SessionCall(ctx context.Context, nodeID string, op api.Op, params any) (any, error) {
	if nodeID == "" {
		return nil, fault.User(fault.Denied, "err.detail.node.identity_required", nil, "node identity required")
	}
	switch op {
	case api.OpNodeHeartbeat:
		return callSession(ctx, params, func(p *api.NodeHeartbeatParams) { p.NodeID = nodeID }, m.heartbeat)
	case api.OpNodeInventoryReport:
		return callSession(ctx, params, func(p *api.NodeInventoryReportParams) { p.NodeID = nodeID }, m.inventoryReport)
	case api.OpNodeHostCapabilitiesReport:
		return callSession(ctx, params, func(p *api.NodeHostCapabilitiesReportParams) { p.NodeID = nodeID }, m.hostCapabilitiesReport)
	case api.OpNodeDesiredGet:
		return callSession(ctx, params, func(p *api.NodeDesiredGetParams) { p.NodeID = nodeID }, m.desiredGet)
	case api.OpNodeDesiredAck:
		return callSession(ctx, params, func(p *api.NodeDesiredAckParams) { p.NodeID = nodeID }, m.desiredAck)
	case api.OpNodeWorkReport:
		return callSession(ctx, params, func(p *api.NodeWorkReportParams) { p.NodeID = nodeID }, m.workReport)
	case api.OpNodeNotifyReport:
		return callSession(ctx, params, func(p *api.NodeNotifyReportParams) { p.NodeID = nodeID }, m.notifyReport)
	case api.OpNodeBackupGrant:
		return callSession(ctx, params, func(p *api.NodeBackupGrantParams) { p.NodeID = nodeID }, m.backupGrant)
	case api.OpNodeBackupReport:
		return callSession(ctx, params, func(p *api.NodeBackupReportParams) { p.NodeID = nodeID }, m.backupReport)
	case api.OpNodeJoin:
		return callSession(ctx, params, nil, m.join)
	default:
		return nil, fault.User(fault.Denied, "err.detail.node.op_not_allowed_on_node_session", map[string]string{"op": fmt.Sprint(op)}, "op %s not allowed on node session", op)
	}
}

func callSession[P any, R any](ctx context.Context, params any, bind func(*P), fn func(module.TypedCall[P]) (R, error)) (any, error) {
	p, ok := module.DecodeTypedParams[P](params)
	if !ok {
		return nil, fault.New(fault.Internal, "node session params type mismatch: got %T, want *%T", params, *new(P))
	}
	if bind != nil {
		bind(p)
	}
	return fn(module.TypedCall[P]{Call: &module.Call{Ctx: ctx, Params: p}, Params: p})
}

func (m *Module) heartbeat(c module.TypedCall[api.NodeHeartbeatParams]) (any, error) {
	p := c.Params
	now := m.now()
	var pending int64
	var offlineSec int
	var desired *api.NodeDesiredEnvelope
	var work []api.NodeWorkItem
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		st, err := m.requireHub(r)
		if err != nil {
			return err
		}
		offlineSec = st.OfflineSec
		n, ok, err := r.NodeGet(p.NodeID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": fmt.Sprint(p.NodeID)}, "node %s not found", p.NodeID)
		}
		if n.Status == dn.StatusRevoked {
			return fault.User(fault.Denied, "err.detail.node.revoked", nil, "node revoked")
		}
		dn.HeartbeatAdvance(&n, now, st.OfflineSec)
		n.AppliedGen = p.AppliedGen
		pending = n.PendingGen
		if err := r.NodePut(n); err != nil {
			return err
		}
		list, err := r.NodeList()
		if err != nil {
			return err
		}
		for i := range list {
			if list[i].ID == n.ID {
				continue
			}
			nn := list[i]
			before := nn.Status
			dn.MarkOffline(&nn, now)
			if nn.Status != before {
				if err := r.NodePut(nn); err != nil {
					return err
				}
			}
		}
		if e, ok, err := r.DesiredGet(p.NodeID); err != nil {
			return err
		} else if ok && e.Generation > n.AppliedGen {
			if err := dn.EnvelopeFresh(e, now); err == nil {
				env := api.NodeDesiredEnvelope{NodeID: e.NodeID, Generation: e.Generation, IssuedAt: e.IssuedAt, ExpiresAt: e.ExpiresAt, IntentsJSON: e.IntentsJSON, Signature: e.Signature}
				desired = &env
			}
		}
		work, err = m.collectWork(r, p.NodeID, st)
		return err
	})
	if err == nil && m.BackupBridge != nil {
		if bwork, berr := m.BackupBridge.PendingBackupWork(c.Ctx, p.NodeID); berr == nil {
			for _, bw := range bwork {
				work = append(work, api.NodeWorkItem{
					ID:       bw.ID,
					Kind:     bw.Kind,
					JobID:    bw.JobID,
					MetaJSON: bw.MetaJSON,
				})
			}
		}
	}
	return api.NodeHeartbeatResult{PendingGen: pending, OfflineSec: offlineSec, Desired: desired, Work: work}, err
}

func (m *Module) collectWork(r Repo, nodeID string, st dn.HubState) ([]api.NodeWorkItem, error) {
	var out []api.NodeWorkItem
	nowTime := m.nowTime()
	wl := m.WorkLeases()
	syncs, err := r.SyncList()
	if err != nil {
		return nil, err
	}
	for _, j := range syncs {
		if terminal(j.Phase) {
			continue
		}
		src := j.SourceNodeID
		if src == "" {
			src = st.NodeID
		}
		if j.PayloadJSON == "" && src == nodeID {
			l, err := wl.IssueOrRefresh(nodeID, j.ID, dn.WorkSyncExtract, nowTime, m.newLeaseID)
			if err != nil {
				return nil, err
			}
			meta, _ := json.Marshal(dn.SyncMeta{SourceNodeID: j.SourceNodeID, Targets: j.Targets, Objects: j.Objects, Conflict: j.Conflict})
			out = append(out, api.NodeWorkItem{ID: l.LeaseID, Kind: string(dn.WorkSyncExtract), JobID: j.ID, MetaJSON: string(meta)})
			continue
		}
		if j.PayloadJSON == "" {
			continue
		}
		for _, tr := range j.TargetResults {
			if tr.NodeID != nodeID || tr.Phase == dn.TargetApplied || tr.Phase == dn.TargetFailed {
				continue
			}
			l, err := wl.IssueOrRefresh(nodeID, j.ID, dn.WorkSyncApply, nowTime, m.newLeaseID)
			if err != nil {
				return nil, err
			}
			meta, _ := json.Marshal(dn.SyncMeta{SourceNodeID: j.SourceNodeID, Targets: j.Targets, Objects: j.Objects, Conflict: j.Conflict})
			out = append(out, api.NodeWorkItem{ID: l.LeaseID, Kind: string(dn.WorkSyncApply), JobID: j.ID, PayloadJSON: j.PayloadJSON, MetaJSON: string(meta)})
		}
	}
	restores, err := r.RestoreList()
	if err != nil {
		return nil, err
	}
	// Cancelled restores that still have staged/pending material need abort cleanup.
	for _, j := range restores {
		if j.Phase != dn.PhaseCancelled || j.TargetNodeID != nodeID {
			continue
		}
		need := false
		for _, tr := range j.TargetResults {
			if tr.NodeID == nodeID && (tr.Phase == dn.TargetStaged || tr.Phase == dn.TargetPending) {
				need = true
				break
			}
		}
		if !need {
			continue
		}
		l, err := wl.IssueOrRefresh(nodeID, j.ID, dn.WorkRestoreAbort, nowTime, m.newLeaseID)
		if err != nil {
			return nil, err
		}
		meta, _ := json.Marshal(dn.RestoreMeta{JobID: j.ID, ServiceName: j.ServiceName, Archive: j.Archive, ContentSHA256: j.ContentSHA256, Remaps: j.Remaps})
		out = append(out, api.NodeWorkItem{ID: l.LeaseID, Kind: string(dn.WorkRestoreAbort), JobID: j.ID, MetaJSON: string(meta)})
	}
	return out, nil
}

func terminal(p dn.JobPhase) bool {
	switch p {
	case dn.PhaseSucceeded, dn.PhaseFailed, dn.PhaseCancelled:
		return true
	}
	return false
}

func (m *Module) workReport(c module.TypedCall[api.NodeWorkReportParams]) (any, error) {
	p := c.Params
	now := m.now()
	nowTime := m.nowTime()

	// Spoke-initiated restore confirm (survives hub restarts via durable RestoreJob ownership).
	if p.WorkID == "" && dn.WorkKind(p.Kind) == dn.WorkRestoreConfirm {
		if p.JobID == "" {
			return nil, fault.User(fault.Invalid, "err.detail.node.invalid_work_id", nil, "invalid work_id")
		}
		err := m.Store.Write(c.Ctx, func(r Repo) error {
			if _, err := m.requireHub(r); err != nil {
				return err
			}
			n, ok, err := r.NodeGet(p.NodeID)
			if err != nil {
				return err
			}
			if !ok || n.Status == dn.StatusRevoked {
				return fault.User(fault.Denied, "err.detail.node.not_admitted", nil, "node not admitted")
			}
			job, ok, err := r.RestoreGet(p.JobID)
			if err != nil {
				return err
			}
			if !ok {
				return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "restore", "name": fmt.Sprint(p.JobID)}, "restore %s not found", p.JobID)
			}
			confirmLease := lease.Lease[WorkScope]{
				LeaseID:       "confirm:" + job.ID,
				OwnerIdentity: job.TargetNodeID,
				State:         lease.StateActive,
				Scope:         WorkScope{JobID: job.ID, Kind: dn.WorkRestoreConfirm},
			}
			if err := confirmLease.VerifyOwner(p.NodeID, nowTime); err != nil {
				return fault.User(fault.Denied, "err.detail.node.confirm_node_id_restore_target", nil, "confirm node_id is not the restore target")
			}
			return m.onRestoreConfirmReport(r, job, p, now)
		})
		if err != nil {
			return nil, err
		}
		return api.OpResult{}, nil
	}

	if p.WorkID == "" {
		return nil, fault.User(fault.Invalid, "err.detail.node.invalid_work_id", nil, "invalid work_id")
	}

	wl, err := m.WorkLeases().VerifyOwner(p.WorkID, p.NodeID, nowTime)
	if err != nil {
		if errors.Is(err, lease.ErrOwnerMismatch) {
			return nil, fault.User(fault.Denied, "err.detail.node.work_lease_owner_mismatch", nil, "work lease owner mismatch")
		}
		return nil, fault.User(fault.Invalid, "err.detail.node.invalid_work_id", nil, "invalid or expired work lease")
	}

	err = m.Store.Write(c.Ctx, func(r Repo) error {
		st, err := m.requireHub(r)
		if err != nil {
			return err
		}
		n, ok, err := r.NodeGet(p.NodeID)
		if err != nil {
			return err
		}
		if !ok || n.Status == dn.StatusRevoked {
			return fault.User(fault.Denied, "err.detail.node.not_admitted", nil, "node not admitted")
		}
		switch wl.Scope.Kind {
		case dn.WorkSyncExtract:
			return m.onSyncExtractReport(r, st, wl.Scope.JobID, p, now)
		case dn.WorkSyncApply:
			if job, ok, err := r.SyncGet(wl.Scope.JobID); err != nil {
				return err
			} else if ok {
				return m.onSyncApplyReport(r, job, p, now)
			}
			return fault.User(fault.NotFound, "err.detail.node.job_not_found", map[string]string{"job": fmt.Sprint(wl.Scope.JobID)}, "job %s not found", wl.Scope.JobID)
		case dn.WorkRestoreAbort:
			job, ok, err := r.RestoreGet(wl.Scope.JobID)
			if err != nil {
				return err
			}
			if !ok {
				return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "restore", "name": fmt.Sprint(wl.Scope.JobID)}, "restore %s not found", wl.Scope.JobID)
			}
			return m.onRestoreAbortReport(r, job, p, now)
		default:
			return fault.User(fault.Invalid, "err.detail.node.unknown_work_kind", map[string]string{"kind": fmt.Sprint(wl.Scope.Kind)}, "unknown work kind %s", wl.Scope.Kind)
		}
	})
	if err != nil {
		return nil, err
	}
	m.WorkLeases().Revoke(wl.LeaseID, nowTime)
	return api.OpResult{}, nil
}

func (m *Module) notifyReport(c module.TypedCall[api.NodeNotifyReportParams]) (any, error) {
	p := c.Params
	if m.NotifyForward == nil {
		return nil, fault.New(fault.Internal, "notification forwarding is not wired")
	}
	return m.NotifyForward.HandleSpokeReport(c.Ctx, *p)
}

func (m *Module) backupGrant(c module.TypedCall[api.NodeBackupGrantParams]) (any, error) {
	p := c.Params
	if m.BackupBridge == nil {
		return nil, fault.New(fault.Internal, "backup bridge is not wired")
	}
	g, err := m.BackupBridge.HandleBackupGrant(c.Ctx, p.NodeID, p.RunID, p.Kind)
	if err != nil {
		return nil, err
	}
	defer clear(g.TargetKey)
	defer clear(g.TargetSecret)
	out := api.NodeBackupGrantResult{
		RunID:                   g.RunID,
		SnapshotID:              g.SnapshotID,
		PolicyID:                g.PolicyID,
		SourceKind:              g.SourceKind,
		SourceSpecJSON:          g.SourceSpecJSON,
		TransferMode:            g.TransferMode,
		InstallationID:          g.InstallationID,
		ObjectKey:               g.ObjectKey,
		ManifestKey:             g.ManifestKey,
		PrevManifestSHA256:      g.PrevManifestSHA256,
		CiphertextSHA256:        g.CiphertextSHA256,
		TargetKeyBase64:         base64.StdEncoding.EncodeToString(g.TargetKey),
		TargetKind:              g.TargetKind,
		TargetConfigJSON:        g.TargetConfigJSON,
		TargetNetworkScope:      g.TargetNetworkScope,
		TargetConditionalCreate: g.TargetConditionalCreate,
		TargetRetentionLockJSON: g.TargetRetentionLockJSON,
	}
	if len(g.TargetSecret) > 0 {
		out.TargetSecretBase64 = base64.StdEncoding.EncodeToString(g.TargetSecret)
	}
	return out, nil
}

func (m *Module) backupReport(c module.TypedCall[api.NodeBackupReportParams]) (any, error) {
	p := c.Params
	if m.BackupBridge == nil {
		return nil, fault.New(fault.Internal, "backup bridge is not wired")
	}
	err := m.BackupBridge.HandleBackupReport(c.Ctx, p.NodeID, port.BackupNodeReport{
		RunID:              p.RunID,
		Kind:               p.Kind,
		Phase:              p.Phase,
		RelayToken:         p.RelayToken,
		SnapshotID:         p.SnapshotID,
		ObjectKey:          p.ObjectKey,
		ManifestKey:        p.ManifestKey,
		HeaderSHA256:       p.HeaderSHA256,
		PayloadSHA256:      p.PayloadSHA256,
		ManifestSHA256:     p.ManifestSHA256,
		PrevManifestSHA256: p.PrevManifestSHA256,
		CiphertextSHA256:   p.CiphertextSHA256,
		CiphertextBytes:    p.CiphertextBytes,
		ErrorCode:          p.ErrorCode,
		ErrorDetail:        p.ErrorDetail,
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}
