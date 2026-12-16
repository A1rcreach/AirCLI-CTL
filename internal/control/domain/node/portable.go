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

// RestoreMeta is attached to restore work items.
type RestoreMeta struct {
	ServiceName   string         `json:"service_name"`
	Archive       string         `json:"archive"`
	ContentSHA256 string         `json:"content_sha256"`
	Remaps        []RestoreRemap `json:"remaps"`
	// StartAfterConfirm is always true: restore must not start the service.
	StartAfterConfirm bool `json:"start_after_confirm"`
}

// SyncMeta is attached to sync.extract / sync.apply work.
type SyncMeta struct {
	SourceNodeID string          `json:"source_node_id"`
	Targets      []string        `json:"targets"`
	Objects      []SyncObjectRef `json:"objects"`
	Conflict     ConflictPolicy  `json:"conflict"`
}
