package node

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// SessionCall runs a node-session op after mTLS has authenticated nodeID.
// TLS is authorization; these ops stay Internal on the public table.
func (m *Module) SessionCall(ctx context.Context, nodeID string, op api.Op, params any) (any, error) {
	if nodeID == "" {
		return nil, fault.New(fault.Denied, "node identity required")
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
	case api.OpNodeJoin:
		return m.join(&module.Call{Ctx: ctx, Params: params})
	default:
		return nil, fault.New(fault.Denied, "op %s not allowed on node session", op)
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
			return fault.New(fault.NotFound, "node %s not found", p.NodeID)
		}
		if n.Status == dn.StatusRevoked {
			return fault.New(fault.Denied, "node revoked")
		}
		if len(p.Capabilities) > dn.MaxCapabilities {
			return fault.New(fault.Invalid, "too many capabilities")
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
	for _, j := range restores {
		if terminal(j.Phase) {
			continue
		}
		meta, _ := json.Marshal(dn.RestoreMeta{JobID: j.ID, ServiceName: j.ServiceName, Archive: j.Archive, ContentSHA256: j.ContentSHA256, Remaps: j.Remaps})
		ready, parts, err := restoreChunksReady(r, j.ID)
		if err != nil {
			return nil, err
		}
		if !ready && j.SourceNodeID == nodeID {
			out = append(out, api.NodeWorkItem{ID: workID(j.ID, "fetch", ""), Kind: string(dn.WorkRestoreFetch), JobID: j.ID, MetaJSON: string(meta)})
			continue
		}
		if !ready {
			continue
		}
		for _, tr := range j.TargetResults {
			if tr.NodeID != nodeID || tr.Phase == dn.TargetApplied || tr.Phase == dn.TargetFailed || tr.Phase == dn.TargetStaged {
				continue
			}
			idx := applyNextIndex(tr)
			if idx < 0 || idx >= len(parts) {
				continue
			}
			enc := base64.StdEncoding.EncodeToString(parts[idx])
			out = append(out, api.NodeWorkItem{ID: workID(j.ID, "apply", nodeID), Kind: string(dn.WorkRestoreApply), JobID: j.ID, PayloadJSON: enc, MetaJSON: string(meta), ChunkIndex: idx, ChunkTotal: len(parts)})
		}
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
		return nil, fault.New(fault.Invalid, "invalid work_id")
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
			return fault.New(fault.Denied, "node not admitted")
		}
		switch kind {
		case "extract":
			return m.onSyncExtractReport(r, jobID, p, now)
		case "fetch":
			return m.onRestoreFetchReport(r, jobID, p, now)
		case "apply":
			if job, ok, err := r.SyncGet(jobID); err != nil {
				return err
			} else if ok {
				return m.onSyncApplyReport(r, job, p, now)
			}
			if job, ok, err := r.RestoreGet(jobID); err != nil {
				return err
			} else if ok {
				return m.onRestoreApplyReport(r, job, p, now)
			}
			return fault.New(fault.NotFound, "job %s not found", jobID)
		case "confirm":
			job, ok, err := r.RestoreGet(jobID)
			if err != nil {
				return err
			}
			if !ok {
				return fault.New(fault.NotFound, "restore %s not found", jobID)
			}
			return m.onRestoreConfirmReport(r, job, p, now)
		case "abort":
			job, ok, err := r.RestoreGet(jobID)
			if err != nil {
				return err
			}
			if !ok {
				return fault.New(fault.NotFound, "restore %s not found", jobID)
			}
			return m.onRestoreAbortReport(r, job, p, now)
		default:
			return fault.New(fault.Invalid, "unknown work kind %s", kind)
		}
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}
