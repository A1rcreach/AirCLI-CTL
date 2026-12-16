package node

import "encoding/json"

// PortableObject is one extracted sync unit.
type PortableObject struct {
	Kind string          `json:"kind"`
	Name string          `json:"name"`
	Body json.RawMessage `json:"body"`
}

// PortablePayload is the sync blob transferred source→targets.
type PortablePayload struct {
	Objects []PortableObject `json:"objects"`
}

// RestoreMeta is attached to restore work items (fetch/apply).
type RestoreMeta struct {
	JobID         string         `json:"job_id"`
	ServiceName   string         `json:"service_name"`
	Archive       string         `json:"archive"`
	ContentSHA256 string         `json:"content_sha256"`
	Remaps        []RestoreRemap `json:"remaps"`
}

// RemapsSidecar is written next to a staged cross-node archive. service.restore
// reads remaps from it; job_id + content_sha256 bind the confirm report to the
// hub restore job. A restore without this sidecar is not a cross-node confirm.
type RemapsSidecar struct {
	JobID         string         `json:"job_id"`
	ContentSHA256 string         `json:"content_sha256"`
	Remaps        []RestoreRemap `json:"remaps"`
}

// SyncMeta is attached to sync.extract / sync.apply work.
type SyncMeta struct {
	SourceNodeID string          `json:"source_node_id"`
	Targets      []string        `json:"targets"`
	Objects      []SyncObjectRef `json:"objects"`
	Conflict     ConflictPolicy  `json:"conflict"`
}

// PendingRestoreConfirm is a confirm report waiting until the hub accepts it.
// Kept in ctl.db so a restart can retry after the remaps sidecar is gone.
type PendingRestoreConfirm struct {
	JobID         string `json:"job_id"`
	Service       string `json:"service"`
	Archive       string `json:"archive"`
	ContentSHA256 string `json:"content_sha256"`
	NodeID        string `json:"node_id"`
	OK            bool   `json:"ok"`
	Error         string `json:"error"`
	UpdatedAt     int64  `json:"updated_at"`
}
