package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

func (m *Module) onSyncExtractReport(r Repo, st dn.HubState, jobID string, p *api.NodeWorkReportParams, now int64) error {
	j, ok, err := r.SyncGet(jobID)
	if err != nil {
		return err
	}
	if !ok {
		return fault.User(fault.NotFound, "err.detail.node.sync_not_found", map[string]string{"sync": fmt.Sprint(jobID)}, "sync %s not found", jobID)
	}
	src := j.SourceNodeID
	if src == "" {
		src = st.NodeID
	}
	if p.NodeID != src {
		return fault.User(fault.Denied, "err.detail.node.work_lease_owner_mismatch", nil, "extract report node_id does not match sync source")
	}
	if terminal(j.Phase) {
		return nil
	}
	if !p.OK {
		j.Phase = dn.PhaseFailed
		j.Error = p.Error
		j.UpdatedAt = now
		return r.SyncPut(j)
	}
	if p.PayloadJSON == "" || p.PayloadSHA256 == "" {
		return fault.User(fault.Invalid, "err.detail.node.extract_report_requires_payload", nil, "extract report requires payload")
	}
	if sha256hex.Sum([]byte(p.PayloadJSON)) != p.PayloadSHA256 {
		return fault.User(fault.Invalid, "err.detail.node.payload_sha256_mismatch", nil, "payload sha256 mismatch")
	}
	j.PayloadJSON = p.PayloadJSON
	j.PayloadSHA256 = p.PayloadSHA256
	j.Phase = dn.PhasePrepared
	j.UpdatedAt = now
	if len(j.TargetResults) == 0 {
		j.TargetResults = dn.InitTargetResults(j.Targets, now)
	}
	return r.SyncPut(j)
}

func (m *Module) onSyncApplyReport(r Repo, j dn.SyncJob, p *api.NodeWorkReportParams, now int64) error {
	isTarget := false
	for _, tid := range j.Targets {
		if tid == p.NodeID {
			isTarget = true
			break
		}
	}
	if !isTarget {
		return fault.User(fault.Denied, "err.detail.node.work_lease_owner_mismatch", nil, "apply report node_id is not a sync target")
	}
	if terminal(j.Phase) {
		return nil
	}
	phase := dn.TargetApplied
	errMsg := ""
	if !p.OK {
		phase = dn.TargetFailed
		errMsg = p.Error
	}
	j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{NodeID: p.NodeID, Phase: phase, Error: errMsg, UpdatedAt: now})
	j.UpdatedAt = now
	j.Phase = dn.PhaseCommitting
	if dn.AnyTargetFailed(j.TargetResults) {
		j.Phase = dn.PhaseFailed
		j.Error = errMsg
		if j.Error == "" {
			j.Error = "target apply failed"
		}
	} else if dn.AllTargetsApplied(j.Targets, j.TargetResults) {
		j.Phase = dn.PhaseSucceeded
		j.Error = ""
		j.PayloadJSON = "" // drop bulk payload after success
	}
	return r.SyncPut(j)
}

func (m *Module) ExecuteWork(ctx context.Context, item api.NodeWorkItem) (ok bool, payloadJSON, payloadSHA, errMsg string) {
	switch dn.WorkKind(item.Kind) {
	case dn.WorkSyncExtract:
		if m.Portable == nil {
			return false, "", "", "portable store not configured"
		}
		var meta dn.SyncMeta
		if err := jsonstrict.Decode([]byte(item.MetaJSON), &meta); err != nil {
			return false, "", "", err.Error()
		}
		payload, err := m.Portable.Extract(ctx, meta.Objects)
		if err != nil {
			return false, "", "", err.Error()
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return false, "", "", err.Error()
		}
		return true, string(b), sha256hex.Sum(b), ""
	case dn.WorkSyncApply:
		if m.Portable == nil {
			return false, "", "", "portable store not configured"
		}
		var meta dn.SyncMeta
		if err := jsonstrict.Decode([]byte(item.MetaJSON), &meta); err != nil {
			return false, "", "", err.Error()
		}
		if item.PayloadJSON == "" {
			return false, "", "", "payload not written"
		}
		var payload dn.PortablePayload
		if err := jsonstrict.Decode([]byte(item.PayloadJSON), &payload); err != nil {
			return false, "", "", err.Error()
		}
		if err := m.Portable.Apply(ctx, payload, meta.Conflict); err != nil {
			return false, "", "", err.Error()
		}
		return true, "", "", ""
	case dn.WorkRestoreAbort:
		if m.Archives == nil {
			return false, "", "", "archive store not configured"
		}
		var meta dn.RestoreMeta
		if err := jsonstrict.Decode([]byte(item.MetaJSON), &meta); err != nil {
			return false, "", "", err.Error()
		}
		if err := m.Archives.AbortStagedRestore(ctx, meta.ServiceName, meta.Archive); err != nil {
			return false, "", "", err.Error()
		}
		return true, "", "", ""
	default:
		return false, "", "", fmt.Sprintf("unknown work kind %s", item.Kind)
	}
}

// ApplyDesired verifies a signed envelope and applies its intents through Plan.
func (m *Module) ApplyDesired(ctx context.Context, nodeID string, env api.NodeDesiredEnvelope, hubPub ed25519.PublicKey, appliedGen int64) (newGen int64, err error) {
	if env.NodeID != nodeID {
		return 0, fault.User(fault.Denied, "err.detail.node.envelope_node_id_mismatch", nil, "envelope node_id mismatch")
	}
	de := dn.DesiredEnvelope{NodeID: env.NodeID, Generation: env.Generation, IssuedAt: env.IssuedAt, ExpiresAt: env.ExpiresAt, IntentsJSON: env.IntentsJSON, Signature: env.Signature}
	if err := platsign.Verify(hubPub, dn.CanonicalUnsigned(de), env.Signature); err != nil {
		return 0, fault.User(fault.Denied, "err.detail.node.bad_envelope_signature", nil, "bad envelope signature")
	}
	now := m.now()
	if err := dn.EnvelopeFresh(de, now); err != nil {
		return 0, err
	}
	if err := dn.NextGeneration(appliedGen, env.Generation); err != nil {
		return 0, err
	}
	var steps []api.Step
	if err := jsonstrict.Decode([]byte(env.IntentsJSON), &steps); err != nil {
		return 0, fault.User(fault.Invalid, "err.detail.node.intents_json_step_array", nil, "intents_json must be a step array")
	}
	if m.Plans == nil {
		return 0, fault.User(fault.Internal, "err.detail.node.plan_applier_not_configured", nil, "plan applier not configured")
	}
	key := fmt.Sprintf("node-desired:%s:%d", nodeID, env.Generation)
	if err := m.Plans.ApplySteps(ctx, key, steps); err != nil {
		return 0, err
	}
	return env.Generation, nil
}
