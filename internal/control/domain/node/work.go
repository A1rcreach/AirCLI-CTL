package node

import (
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// WorkKind is one unit of hub→node work delivered on the session.
type WorkKind string

const (
	WorkSyncExtract    WorkKind = "sync.extract"
	WorkSyncApply      WorkKind = "sync.apply"
	WorkRestoreFetch   WorkKind = "restore.fetch"
	WorkRestoreApply   WorkKind = "restore.apply"
	WorkRestoreAbort   WorkKind = "restore.abort"
	WorkRestoreConfirm WorkKind = "restore.confirm"
	WorkBackupRun      WorkKind = "backup.run"
	WorkBackupRestore  WorkKind = "backup.restore"
)

// BackupRunWorkMeta is the credential-free work item payload delivered on
// heartbeat for WorkBackupRun. Spoke obtains scoped credentials via
// node.session.backup.grant.
type BackupRunWorkMeta struct {
	RunID        string `json:"run_id"`
	SnapshotID   string `json:"snapshot_id"`
	PolicyID     string `json:"policy_id"`
	SourceKind   string `json:"source_kind"`
	SourceSpec   string `json:"source_spec_json"`
	TransferMode string `json:"transfer_mode"`
}

// BackupRestoreWorkMeta is the credential-free work item payload delivered on
// heartbeat for WorkBackupRestore.
type BackupRestoreWorkMeta struct {
	RestoreID    string         `json:"restore_id"`
	SnapshotID   string         `json:"snapshot_id"`
	ServiceName  string         `json:"service_name"`
	SourceKind   string         `json:"source_kind"`
	Mounts       []string       `json:"mounts,omitempty"`
	Remaps       []RestoreRemap `json:"remaps,omitempty"`
	TransferMode string         `json:"transfer_mode"`
	RelayToken   string         `json:"relay_token,omitempty"` // hub_relay: opaque staging token (≠ restore_id)
	CreateJSON   string         `json:"create_json,omitempty"` // remapped docker recreate payload
}

// TargetPhase is per-target progress inside a sync or restore job.
type TargetPhase string

const (
	TargetPending TargetPhase = "pending"
	TargetStaged  TargetPhase = "staged"
	TargetApplied TargetPhase = "applied"
	TargetFailed  TargetPhase = "failed"
)

// TargetResult records one target's real outcome (not hub bookkeeping).
type TargetResult struct {
	NodeID    string
	Phase     TargetPhase
	Error     string
	UpdatedAt int64
}

// WorkItem is offered to a node on heartbeat; the node reports via WorkReport.
type WorkItem struct {
	ID          string
	Kind        WorkKind
	JobID       string
	PayloadJSON string
	MetaJSON    string
}

// SyncJob fields PayloadJSON and TargetResults are set by the hub as work progresses.
// PhaseSucceeded is set only when every target reports TargetApplied.

// RequireRestoreRemaps refuses a cross-node restore that lacks required remaps.
// RunAsUser and RunAsGroup are always required; any PathFrom/PortFrom must pair with To.
func RequireRestoreRemaps(remaps []RestoreRemap) error {
	if len(remaps) == 0 {
		return fault.User(fault.Invalid, "err.detail.node.restore_requires_remaps", nil, "restore requires remaps (run_as_user and run_as_group)")
	}
	hasUser, hasGroup := false, false
	for i, r := range remaps {
		if strings.TrimSpace(r.RunAsUser) != "" {
			hasUser = true
		}
		if strings.TrimSpace(r.RunAsGroup) != "" {
			hasGroup = true
		}
		if r.PathFrom != "" && r.PathTo == "" {
			return fault.User(fault.Invalid, "err.detail.node.remap_path_to_required", map[string]string{"index": fmt.Sprint(i)}, "remap[%d]: path_to required when path_from set", i)
		}
		if r.PathTo != "" && r.PathFrom == "" {
			return fault.User(fault.Invalid, "err.detail.node.remap_path_from_required", map[string]string{"index": fmt.Sprint(i)}, "remap[%d]: path_from required when path_to set", i)
		}
		if r.PortFrom != 0 && r.PortTo == 0 {
			return fault.User(fault.Invalid, "err.detail.node.remap_port_to_required", map[string]string{"index": fmt.Sprint(i)}, "remap[%d]: port_to required when port_from set", i)
		}
		if r.PortTo != 0 && r.PortFrom == 0 {
			return fault.User(fault.Invalid, "err.detail.node.remap_port_from_required", map[string]string{"index": fmt.Sprint(i)}, "remap[%d]: port_from required when port_to set", i)
		}
	}
	if !hasUser {
		return fault.User(fault.Invalid, "err.detail.node.restore_requires_run_as_user", nil, "restore requires run_as_user in remaps")
	}
	if !hasGroup {
		return fault.User(fault.Invalid, "err.detail.node.restore_requires_run_as_group", nil, "restore requires run_as_group in remaps")
	}
	return nil
}

// AllTargetsApplied reports whether every listed target has TargetApplied.
func AllTargetsApplied(targets []string, results []TargetResult) bool {
	if len(targets) == 0 {
		return false
	}
	by := map[string]TargetPhase{}
	for _, r := range results {
		by[r.NodeID] = r.Phase
	}
	for _, id := range targets {
		if by[id] != TargetApplied {
			return false
		}
	}
	return true
}

// AnyTargetFailed reports whether any target reported TargetFailed.
func AnyTargetFailed(results []TargetResult) bool {
	for _, r := range results {
		if r.Phase == TargetFailed {
			return true
		}
	}
	return false
}

// UpsertTargetResult replaces or appends a result for nodeID.
func UpsertTargetResult(results []TargetResult, next TargetResult) []TargetResult {
	for i := range results {
		if results[i].NodeID == next.NodeID {
			results[i] = next
			return results
		}
	}
	return append(results, next)
}

// InitTargetResults seeds pending rows for each target id.
func InitTargetResults(targets []string, now int64) []TargetResult {
	out := make([]TargetResult, 0, len(targets))
	for _, id := range targets {
		out = append(out, TargetResult{NodeID: id, Phase: TargetPending, UpdatedAt: now})
	}
	return out
}
