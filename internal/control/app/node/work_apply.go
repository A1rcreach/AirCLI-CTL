package node

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

func (m *Module) onSyncExtractReport(r Repo, jobID string, p *api.NodeWorkReportParams, now int64) error {
	j, ok, err := r.SyncGet(jobID)
	if err != nil {
		return err
	}
	if !ok {
		return fault.New(fault.NotFound, "sync %s not found", jobID)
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
		return fault.New(fault.Invalid, "extract report requires payload")
	}
	if sha256hex.Sum([]byte(p.PayloadJSON)) != p.PayloadSHA256 {
		return fault.New(fault.Invalid, "payload sha256 mismatch")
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

func (m *Module) onRestoreFetchReport(r Repo, jobID string, p *api.NodeWorkReportParams, now int64) error {
	j, ok, err := r.RestoreGet(jobID)
	if err != nil {
		return err
	}
	if !ok {
		return fault.New(fault.NotFound, "restore %s not found", jobID)
	}
	if terminal(j.Phase) {
		return nil
	}
	if !p.OK {
		j.Phase = dn.PhaseFailed
		j.Error = p.Error
		j.UpdatedAt = now
		return r.RestorePut(j)
	}
	raw, err := base64.StdEncoding.DecodeString(p.PayloadJSON)
	if err != nil {
		return fault.New(fault.Invalid, "archive payload must be base64")
	}
	if sha256hex.Sum(raw) != j.ContentSHA256 {
		j.Phase = dn.PhaseFailed
		j.Error = "content hash mismatch"
		j.UpdatedAt = now
		return r.RestorePut(j)
	}
	j.PayloadJSON = p.PayloadJSON
	j.Phase = dn.PhasePrepared
	j.UpdatedAt = now
	if len(j.TargetResults) == 0 {
		j.TargetResults = dn.InitTargetResults([]string{j.TargetNodeID}, now)
	}
	return r.RestorePut(j)
}

func (m *Module) onRestoreApplyReport(r Repo, j dn.RestoreJob, p *api.NodeWorkReportParams, now int64) error {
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
			j.Error = "target restore failed"
		}
	} else if dn.AllTargetsApplied([]string{j.TargetNodeID}, j.TargetResults) {
		j.Phase = dn.PhaseSucceeded
		j.Error = ""
		j.PayloadJSON = ""
	}
	return r.RestorePut(j)
}

// ExecuteWork runs one work item locally on a spoke (or hub-as-source) and
// returns the report fields. It does not talk to the hub.
func (m *Module) ExecuteWork(ctx context.Context, item api.NodeWorkItem) (ok bool, payloadJSON, payloadSHA, errMsg string) {
	switch dn.WorkKind(item.Kind) {
	case dn.WorkSyncExtract:
		if m.Portable == nil {
			return false, "", "", "portable store not configured"
		}
		var meta dn.SyncMeta
		if err := json.Unmarshal([]byte(item.MetaJSON), &meta); err != nil {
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
		if err := json.Unmarshal([]byte(item.MetaJSON), &meta); err != nil {
			return false, "", "", err.Error()
		}
		var payload dn.PortablePayload
		if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
			return false, "", "", err.Error()
		}
		if err := m.Portable.Apply(ctx, payload, meta.Conflict); err != nil {
			return false, "", "", err.Error()
		}
		return true, "", "", ""
	case dn.WorkRestoreFetch:
		if m.Archives == nil {
			return false, "", "", "archive store not configured"
		}
		var meta dn.RestoreMeta
		if err := json.Unmarshal([]byte(item.MetaJSON), &meta); err != nil {
			return false, "", "", err.Error()
		}
		raw, err := m.Archives.ReadArchive(ctx, meta.ServiceName, meta.Archive)
		if err != nil {
			return false, "", "", err.Error()
		}
		if sha256hex.Sum(raw) != meta.ContentSHA256 {
			return false, "", "", "content hash mismatch"
		}
		enc := base64.StdEncoding.EncodeToString(raw)
		return true, enc, meta.ContentSHA256, ""
	case dn.WorkRestoreApply:
		if m.Archives == nil {
			return false, "", "", "archive store not configured"
		}
		var meta dn.RestoreMeta
		if err := json.Unmarshal([]byte(item.MetaJSON), &meta); err != nil {
			return false, "", "", err.Error()
		}
		if err := dn.RequireRestoreRemaps(meta.Remaps); err != nil {
			return false, "", "", err.Error()
		}
		raw, err := base64.StdEncoding.DecodeString(item.PayloadJSON)
		if err != nil {
			return false, "", "", "archive payload must be base64"
		}
		if sha256hex.Sum(raw) != meta.ContentSHA256 {
			return false, "", "", "content hash mismatch"
		}
		// Stage only — do not start the service.
		if err := m.Archives.StageRestore(ctx, meta.ServiceName, meta.Archive, raw, meta.Remaps); err != nil {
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
		return 0, fault.New(fault.Denied, "envelope node_id mismatch")
	}
	de := dn.DesiredEnvelope{NodeID: env.NodeID, Generation: env.Generation, IssuedAt: env.IssuedAt, ExpiresAt: env.ExpiresAt, IntentsJSON: env.IntentsJSON, Signature: env.Signature}
	if err := platsign.Verify(hubPub, dn.CanonicalUnsigned(de), env.Signature); err != nil {
		return 0, fault.New(fault.Denied, "bad envelope signature")
	}
	now := m.now()
	if err := dn.EnvelopeFresh(de, now); err != nil {
		return 0, fault.New(fault.Invalid, "%s", err.Error())
	}
	if err := dn.NextGeneration(appliedGen, env.Generation); err != nil {
		return 0, fault.New(fault.Conflict, "%s", err.Error())
	}
	var steps []api.Step
	if err := json.Unmarshal([]byte(env.IntentsJSON), &steps); err != nil {
		return 0, fault.New(fault.Invalid, "intents_json must be a step array")
	}
	if m.Plans == nil {
		return 0, fault.New(fault.Internal, "plan applier not configured")
	}
	key := fmt.Sprintf("node-desired:%s:%d", nodeID, env.Generation)
	if err := m.Plans.ApplySteps(ctx, key, steps); err != nil {
		return 0, err
	}
	return env.Generation, nil
}
