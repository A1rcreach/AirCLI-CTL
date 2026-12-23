package node

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// SessionCall runs a node-session op after mTLS has authenticated nodeID.
// TLS is authorization; these ops stay Internal on the public table.
func (m *Module) SessionCall(ctx context.Context, nodeID string, op api.Op, params any) (any, error) {
	if nodeID == "" {
		return nil, fault.User(fault.Denied, "err.detail.node.identity_required", nil, "node identity required")
	}
	switch op {
	case api.OpNodeHeartbeat:
		p := params.(*api.NodeHeartbeatParams)
		p.NodeID = nodeID
		return m.heartbeat(&module.Call{Ctx: ctx, Params: p})
	case api.OpNodeInventoryReport:
		p := params.(*api.NodeInventoryReportParams)
		p.NodeID = nodeID
		return m.inventoryReport(&module.Call{Ctx: ctx, Params: p})
	case api.OpNodeDesiredGet:
		p := params.(*api.NodeDesiredGetParams)
		p.NodeID = nodeID
		return m.desiredGet(&module.Call{Ctx: ctx, Params: p})
	case api.OpNodeDesiredAck:
		p := params.(*api.NodeDesiredAckParams)
		p.NodeID = nodeID
		return m.desiredAck(&module.Call{Ctx: ctx, Params: p})
	case api.OpNodeWorkReport:
		p := params.(*api.NodeWorkReportParams)
		p.NodeID = nodeID
		return m.workReport(&module.Call{Ctx: ctx, Params: p})
	case api.OpNodeNotifyReport:
		p := params.(*api.NodeNotifyReportParams)
		p.NodeID = nodeID
		return m.notifyReport(&module.Call{Ctx: ctx, Params: p})
	case api.OpNodeBackupGrant:
		p := params.(*api.NodeBackupGrantParams)
		p.NodeID = nodeID
		return m.backupGrant(&module.Call{Ctx: ctx, Params: p})
	case api.OpNodeBackupReport:
		p := params.(*api.NodeBackupReportParams)
		p.NodeID = nodeID
		return m.backupReport(&module.Call{Ctx: ctx, Params: p})
	case api.OpNodeJoin:
		return m.join(&module.Call{Ctx: ctx, Params: params})
	default:
		return nil, fault.User(fault.Denied, "err.detail.node.op_not_allowed_on_node_session", map[string]string{"op": fmt.Sprint(op)}, "op %s not allowed on node session", op)
	}
}

func (m *Module) heartbeat(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeHeartbeatParams)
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
		if len(p.Capabilities) > dn.MaxCapabilities {
			return fault.User(fault.Invalid, "err.detail.node.too_many_capabilities", nil, "too many capabilities")
		}
		dn.HeartbeatAdvance(&n, now, st.OfflineSec)
		n.AppliedGen = p.AppliedGen
		n.Capabilities = append([]string(nil), p.Capabilities...)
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
			meta, _ := json.Marshal(dn.SyncMeta{SourceNodeID: j.SourceNodeID, Targets: j.Targets, Objects: j.Objects, Conflict: j.Conflict})
			out = append(out, api.NodeWorkItem{ID: workID(j.ID, "extract", ""), Kind: string(dn.WorkSyncExtract), JobID: j.ID, MetaJSON: string(meta)})
			continue
		}
		if j.PayloadJSON == "" {
			continue
		}
		for _, tr := range j.TargetResults {
			if tr.NodeID != nodeID || tr.Phase == dn.TargetApplied || tr.Phase == dn.TargetFailed {
				continue
			}
			meta, _ := json.Marshal(dn.SyncMeta{SourceNodeID: j.SourceNodeID, Targets: j.Targets, Objects: j.Objects, Conflict: j.Conflict})
			out = append(out, api.NodeWorkItem{ID: workID(j.ID, "apply", nodeID), Kind: string(dn.WorkSyncApply), JobID: j.ID, PayloadJSON: j.PayloadJSON, MetaJSON: string(meta)})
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
		meta, _ := json.Marshal(dn.RestoreMeta{JobID: j.ID, ServiceName: j.ServiceName, Archive: j.Archive, ContentSHA256: j.ContentSHA256, Remaps: j.Remaps})
		out = append(out, api.NodeWorkItem{ID: workID(j.ID, "abort", nodeID), Kind: string(dn.WorkRestoreAbort), JobID: j.ID, MetaJSON: string(meta)})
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

func workID(jobID, kind, nodeID string) string {
	if nodeID == "" {
		return jobID + ":" + kind
	}
	return jobID + ":" + kind + ":" + nodeID
}

func parseWorkID(id string) (jobID, kind, nodeID string) {
	parts := strings.Split(id, ":")
	if len(parts) < 2 {
		return id, "", ""
	}
	jobID = parts[0]
	kind = parts[1]
	if len(parts) >= 3 {
		nodeID = parts[2]
	}
	return jobID, kind, nodeID
}

func (m *Module) workReport(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeWorkReportParams)
	now := m.now()
	jobID, kind, _ := parseWorkID(p.WorkID)
	if jobID == "" || kind == "" {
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
		switch kind {
		case "extract":
			return m.onSyncExtractReport(r, jobID, p, now)
		case "apply":
			if job, ok, err := r.SyncGet(jobID); err != nil {
				return err
			} else if ok {
				return m.onSyncApplyReport(r, job, p, now)
			}
			return fault.User(fault.NotFound, "err.detail.node.job_not_found", map[string]string{"job": fmt.Sprint(jobID)}, "job %s not found", jobID)
		case "confirm":
			job, ok, err := r.RestoreGet(jobID)
			if err != nil {
				return err
			}
			if !ok {
				return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "restore", "name": fmt.Sprint(jobID)}, "restore %s not found", jobID)
			}
			return m.onRestoreConfirmReport(r, job, p, now)
		case "abort":
			job, ok, err := r.RestoreGet(jobID)
			if err != nil {
				return err
			}
			if !ok {
				return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "restore", "name": fmt.Sprint(jobID)}, "restore %s not found", jobID)
			}
			return m.onRestoreAbortReport(r, job, p, now)
		default:
			return fault.User(fault.Invalid, "err.detail.node.unknown_work_kind", map[string]string{"kind": fmt.Sprint(kind)}, "unknown work kind %s", kind)
		}
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

func (m *Module) notifyReport(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeNotifyReportParams)
	if m.NotifyForward == nil {
		return nil, fault.New(fault.Internal, "notification forwarding is not wired")
	}
	return m.NotifyForward.HandleSpokeReport(c.Ctx, *p)
}

func (m *Module) backupGrant(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeBackupGrantParams)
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

func (m *Module) backupReport(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeBackupReportParams)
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
