package api

import "encoding/json"

// Node operations: hub directory, join tokens, desired envelopes, sync and
// cross-node restore. Inventory authority stays on each node; the hub
// aggregates directory rows and orchestrates jobs.
const (
	OpNodeHubStatus  Op = "node.hub.status"
	OpNodeHubEnable  Op = "node.hub.enable"
	OpNodeHubDisable Op = "node.hub.disable"

	OpNodeTokenCreate Op = "node.token.create"
	OpNodeTokenList   Op = "node.token.list"
	OpNodeTokenRevoke Op = "node.token.revoke"

	OpNodeJoin      Op = "node.join"
	OpNodeLeave     Op = "node.leave"
	OpNodeList      Op = "node.list"
	OpNodeShow      Op = "node.show"
	OpNodeRename    Op = "node.rename"
	OpNodeLabelsSet Op = "node.labels.set"
	OpNodeRevoke    Op = "node.revoke"

	OpNodeHeartbeat              Op = "node.session.heartbeat"
	OpNodeInventoryReport        Op = "node.inventory.report"
	OpNodeHostCapabilitiesReport Op = "node.host_capabilities.report"

	OpNodeDesiredSubmit Op = "node.desired.submit"
	OpNodeDesiredGet    Op = "node.desired.get"
	OpNodeDesiredAck    Op = "node.desired.ack"

	OpNodeSyncCreate Op = "node.sync.create"
	OpNodeSyncShow   Op = "node.sync.show"
	OpNodeSyncList   Op = "node.sync.list"
	OpNodeSyncCancel Op = "node.sync.cancel"

	OpNodeRestoreCreate Op = "node.restore.create"
	OpNodeRestoreShow   Op = "node.restore.show"
	OpNodeRestoreList   Op = "node.restore.list"
	OpNodeRestoreCancel Op = "node.restore.cancel"

	OpNodeWorkReport   Op = "node.session.work.report"
	OpNodeNotifyReport Op = "node.session.notify.report"
	OpNodeBackupGrant  Op = "node.session.backup.grant"
	OpNodeBackupReport Op = "node.session.backup.report"
	OpNodeEnroll       Op = "node.enroll"
	// OpNodeDescribe returns the facts of an operation on this
	// node. Only the Hub asks, over the node tunnel, before it authorizes.
	OpNodeDescribe Op = "node.describe"
)

// NodeDescribeAsk is one operation in a batch describe.
type NodeDescribeAsk struct {
	Op     Op              `json:"op"`
	Params json.RawMessage `json:"params"`
}

// NodeDescribeParams asks this node for the facts of op, or of Many.
type NodeDescribeParams struct {
	Op     Op                `json:"op,omitempty"`
	Params json.RawMessage   `json:"params,omitempty"`
	Many   []NodeDescribeAsk `json:"many,omitempty"`
}

// NodeDropPlanParams asks this node to delete a stored reconcile plan by ID
// over StreamDropPlan.
type NodeDropPlanParams struct {
	ID string `json:"id"`
}

// NodeDescribed is the facts of one operation on this node. Describe
// returns facts only; it does not authorize. Many holds the batch
// answer, in the same order as the request. Proposed is the service
// contract a service.create or service.update would install. Services
// holds every service a reconcile.plan / reconcile.status scope or a
// multi-service reconcile.apply touches.
type NodeDescribed struct {
	Kind     string              `json:"kind"`
	Name     string              `json:"name,omitempty"`
	Owner    string              `json:"owner,omitempty"`
	Revision int64               `json:"revision,omitempty"`
	Service  map[string]string   `json:"service,omitempty"`
	Proposed map[string]string   `json:"proposed,omitempty"`
	Services []map[string]string `json:"services,omitempty"`
	Many     []NodeDescribed     `json:"many,omitempty"`
}

// NodeInfo is one directory row as the hub sees it (summary cache, not authority).
type NodeInfo struct {
	ID                    string            `json:"id"`
	Name                  string            `json:"name"`
	Labels                map[string]string `json:"labels"`
	Status                string            `json:"status"`
	CertFP                string            `json:"cert_fp"`
	JoinedAt              int64             `json:"joined_at"`
	LastSeen              int64             `json:"last_seen"`
	AppliedGen            int64             `json:"applied_generation"`
	PendingGen            int64             `json:"pending_generation"`
	InventoryAsOf         int64             `json:"inventory_as_of"`
	InventoryStale        bool              `json:"inventory_stale"`
	HostCapabilities      []HostCapability  `json:"host_capabilities"`
	HostCapabilitiesAsOf  int64             `json:"host_capabilities_as_of"`
	HostCapabilitiesStale bool              `json:"host_capabilities_stale"`
}

// NodeListResult lists directory rows.
type NodeListResult struct {
	Nodes []NodeInfo `json:"nodes"`
}

// NodeShowParams selects a node by id.
type NodeShowParams struct {
	ID string `json:"id"`
}

// NodeShowResult is one node plus its last inventory JSON (opaque summary).
type NodeShowResult struct {
	Node          NodeInfo `json:"node"`
	InventoryJSON string   `json:"inventory_json"`
}

// NodeRenameParams renames a node.
type NodeRenameParams struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// NodeLabelsSetParams replaces labels.
type NodeLabelsSetParams struct {
	ID     string            `json:"id"`
	Labels map[string]string `json:"labels"`
}

// NodeRevokeParams revokes a node's certificate and marks it revoked.
type NodeRevokeParams struct {
	ID string `json:"id"`
}

// NodeHubStatusResult reports whether this control service is a hub and its local enrollment.
type NodeHubStatusResult struct {
	Mode          string `json:"mode"`
	NodeID        string `json:"node_id"`
	HubEndpoint   string `json:"hub_endpoint"`
	HeartbeatSec  int    `json:"heartbeat_sec"`
	OfflineSec    int    `json:"offline_sec"`
	CAFingerprint string `json:"ca_fingerprint"`
}

// NodeHubEnableParams turns this control service into a hub (creates platform CA if absent).
type NodeHubEnableParams struct {
	HeartbeatSec int    `json:"heartbeat_sec"`
	OfflineSec   int    `json:"offline_sec"`
	Listen       string `json:"listen"`
}

// NodeTokenCreateParams issues a join token.
type NodeTokenCreateParams struct {
	Kind      string `json:"kind"` // once|reusable
	Label     string `json:"label"`
	ExpiresIn int    `json:"expires_in"` // seconds; 0 = never
	Uses      int    `json:"uses"`       // reusable only; 0 = unlimited
}

// NodeTokenCreateResult returns the secret once.
type NodeTokenCreateResult struct {
	ID        string `json:"id"`
	Token     string `json:"token"`
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	ExpiresAt int64  `json:"expires_at"`
	UsesLeft  int    `json:"uses_left"`
}

// NodeTokenInfo is a token without its secret.
type NodeTokenInfo struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	ExpiresAt int64  `json:"expires_at"`
	UsesLeft  int    `json:"uses_left"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
	RevokedAt int64  `json:"revoked_at"`
}

// NodeTokenListResult lists tokens.
type NodeTokenListResult struct {
	Tokens []NodeTokenInfo `json:"tokens"`
}

// NodeTokenRevokeParams revokes by id.
type NodeTokenRevokeParams struct {
	ID string `json:"id"`
}

// NodeJoinParams is presented by a joining node (or by an admin bootstrapping locally).
type NodeJoinParams struct {
	Token     string            `json:"token" audit:"drop"`
	Name      string            `json:"name" audit:"keep"`
	PublicKey string            `json:"public_key" audit:"keep"` // PEM or raw hex ed25519; hub stores and binds
	Labels    map[string]string `json:"labels" audit:"drop"`
}

// NodeJoinResult returns the assigned identity material.
type NodeJoinResult struct {
	NodeID       string `json:"node_id"`
	CACertPEM    string `json:"ca_cert_pem"`
	NodeCertPEM  string `json:"node_cert_pem"`
	HubEndpoint  string `json:"hub_endpoint"`
	HeartbeatSec int    `json:"heartbeat_sec"`
	OfflineSec   int    `json:"offline_sec"`
}

// NodeLeaveParams leaves the hub (spoke side) or removes self enrollment.
type NodeLeaveParams struct {
	ID string `json:"id"` // optional; empty = this node's enrollment
}

// NodeHeartbeatParams is the spoke keepalive.
type NodeHeartbeatParams struct {
	NodeID     string `json:"node_id"`
	AppliedGen int64  `json:"applied_generation"`
}

// NodeWorkItem is hub→node work offered on the session.
type NodeWorkItem struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	JobID       string `json:"job_id"`
	PayloadJSON string `json:"payload_json"`
	MetaJSON    string `json:"meta_json"`
	ChunkIndex  int    `json:"chunk_index,omitempty"`
	ChunkTotal  int    `json:"chunk_total,omitempty"`
}

// NodeTargetResult is one target's real apply outcome.
type NodeTargetResult struct {
	NodeID    string `json:"node_id"`
	Phase     string `json:"phase"`
	Error     string `json:"error"`
	UpdatedAt int64  `json:"updated_at"`
}

// NodeHeartbeatResult may carry pending desired, offline hint, and work.
type NodeHeartbeatResult struct {
	PendingGen int64                `json:"pending_generation"`
	OfflineSec int                  `json:"offline_sec"`
	Desired    *NodeDesiredEnvelope `json:"desired,omitempty"`
	Work       []NodeWorkItem       `json:"work,omitempty"`
}

// NodeWorkReportParams reports the outcome of one work item.
type NodeWorkReportParams struct {
	NodeID        string `json:"node_id"`
	WorkID        string `json:"work_id"`
	JobID         string `json:"job_id,omitempty"`
	Kind          string `json:"kind,omitempty"`
	OK            bool   `json:"ok"`
	Error         string `json:"error"`
	PayloadJSON   string `json:"payload_json"`
	PayloadSHA256 string `json:"payload_sha256"`
	ChunkIndex    int    `json:"chunk_index,omitempty"`
	ChunkTotal    int    `json:"chunk_total,omitempty"`
}

// NodeEnrollParams is spoke-side enroll against a hub endpoint.
type NodeEnrollParams struct {
	HubEndpoint   string            `json:"hub_endpoint" audit:"keep"`
	CAFingerprint string            `json:"ca_fingerprint" audit:"keep"` // required: platform CA fingerprint from hub status
	Token         string            `json:"token" audit:"drop"`
	Name          string            `json:"name" audit:"keep"`
	Labels        map[string]string `json:"labels" audit:"drop"`
}

// NodeEnrollResult is local enrollment after a successful join.
type NodeEnrollResult struct {
	NodeID       string `json:"node_id"`
	HubEndpoint  string `json:"hub_endpoint"`
	HeartbeatSec int    `json:"heartbeat_sec"`
	OfflineSec   int    `json:"offline_sec"`
}

// NodeInventoryReportParams pushes a non-authoritative summary snapshot.
type NodeInventoryReportParams struct {
	NodeID        string `json:"node_id"`
	InventoryJSON string `json:"inventory_json"`
}

// HostCapability is one observed host-level ability of a managed server
// (a runtime engine today; later host agents share the same shape).
type HostCapability struct {
	Kind     string `json:"kind"`
	State    string `json:"state"`
	Version  string `json:"version,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Flavor   string `json:"flavor,omitempty"`
	Reason   Text   `json:"reason,omitempty"`
}

// NodeHostCapabilitiesReportParams pushes the non-authoritative host
// capability snapshot the hub caches on the directory node.
type NodeHostCapabilitiesReportParams struct {
	NodeID               string `json:"node_id"`
	HostCapabilitiesJSON string `json:"host_capabilities_json"`
}

// NodeDesiredSubmitParams issues a new signed envelope for a node.
type NodeDesiredSubmitParams struct {
	NodeID      string `json:"node_id"`
	IntentsJSON string `json:"intents_json"`
	TTLSec      int    `json:"ttl_sec"` // 0 = default
}

// NodeDesiredSubmitResult returns the envelope the hub stored and signed.
type NodeDesiredSubmitResult struct {
	Envelope NodeDesiredEnvelope `json:"envelope"`
}

// NodeDesiredEnvelope is the wire form of a signed desired state.
type NodeDesiredEnvelope struct {
	NodeID      string `json:"node_id"`
	Generation  int64  `json:"generation"`
	IssuedAt    int64  `json:"issued_at"`
	ExpiresAt   int64  `json:"expires_at"`
	IntentsJSON string `json:"intents_json"`
	Signature   string `json:"signature"`
}

// NodeDesiredGetParams fetches the pending envelope for a node (spoke pull).
type NodeDesiredGetParams struct {
	NodeID string `json:"node_id"`
}

// NodeDesiredGetResult is empty when nothing is pending above applied.
type NodeDesiredGetResult struct {
	Present  bool                `json:"present"`
	Envelope NodeDesiredEnvelope `json:"envelope"`
}

// NodeDesiredAckParams acknowledges apply result.
type NodeDesiredAckParams struct {
	NodeID     string `json:"node_id"`
	Generation int64  `json:"generation"`
	OK         bool   `json:"ok"`
	Error      string `json:"error"`
}

// NodeSyncObjectRef names a portable object.
type NodeSyncObjectRef struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// NodeSyncCreateParams starts a sync job.
type NodeSyncCreateParams struct {
	SourceNodeID string              `json:"source_node_id"`
	Targets      []string            `json:"targets"`
	Objects      []NodeSyncObjectRef `json:"objects"`
	Conflict     string              `json:"conflict"` // reject|source_wins
}

// NodeSyncJob is the job as returned to clients.
type NodeSyncJob struct {
	ID            string              `json:"id"`
	SourceNodeID  string              `json:"source_node_id"`
	Targets       []string            `json:"targets"`
	Objects       []NodeSyncObjectRef `json:"objects"`
	Conflict      string              `json:"conflict"`
	Phase         string              `json:"phase"`
	Error         string              `json:"error"`
	CreatedBy     string              `json:"created_by"`
	CreatedAt     int64               `json:"created_at"`
	UpdatedAt     int64               `json:"updated_at"`
	PayloadSHA256 string              `json:"payload_sha256"`
	TargetResults []NodeTargetResult  `json:"target_results"`
}

// NodeSyncCreateResult returns the new job.
type NodeSyncCreateResult struct {
	Job NodeSyncJob `json:"job"`
}

// NodeSyncShowParams selects a job.
type NodeSyncShowParams struct {
	ID string `json:"id"`
}

// NodeSyncListResult lists jobs newest first.
type NodeSyncListResult struct {
	Jobs []NodeSyncJob `json:"jobs"`
}

// NodeSyncCancelParams cancels a job that is not terminal.
type NodeSyncCancelParams struct {
	ID string `json:"id"`
}

// NodeRestoreRemap is one remap entry.
type NodeRestoreRemap struct {
	RunAsUser  string `json:"run_as_user"`
	RunAsGroup string `json:"run_as_group"`
	PathFrom   string `json:"path_from"`
	PathTo     string `json:"path_to"`
	PortFrom   int    `json:"port_from"`
	PortTo     int    `json:"port_to"`
}

// NodeRestoreCreateParams starts a cross-node restore.
type NodeRestoreCreateParams struct {
	SourceNodeID  string             `json:"source_node_id"`
	TargetNodeID  string             `json:"target_node_id"`
	ServiceName   string             `json:"service_name"`
	Archive       string             `json:"archive"`
	ContentSHA256 string             `json:"content_sha256"`
	Remaps        []NodeRestoreRemap `json:"remaps"`
}

// NodeRestoreJob is returned to clients.
type NodeRestoreJob struct {
	ID            string             `json:"id"`
	SourceNodeID  string             `json:"source_node_id"`
	TargetNodeID  string             `json:"target_node_id"`
	ServiceName   string             `json:"service_name"`
	Archive       string             `json:"archive"`
	ContentSHA256 string             `json:"content_sha256"`
	Remaps        []NodeRestoreRemap `json:"remaps"`
	Phase         string             `json:"phase"`
	Error         string             `json:"error"`
	CreatedBy     string             `json:"created_by"`
	CreatedAt     int64              `json:"created_at"`
	UpdatedAt     int64              `json:"updated_at"`
	TargetResults []NodeTargetResult `json:"target_results"`
}

// NodeRestoreCreateResult returns the new job.
type NodeRestoreCreateResult struct {
	Job NodeRestoreJob `json:"job"`
}

// NodeRestoreShowParams selects a job.
type NodeRestoreShowParams struct {
	ID string `json:"id"`
}

// NodeRestoreListResult lists jobs.
type NodeRestoreListResult struct {
	Jobs []NodeRestoreJob `json:"jobs"`
}

// NodeRestoreCancelParams cancels a non-terminal job.
type NodeRestoreCancelParams struct {
	ID string `json:"id"`
}

// NodeBackupGrantParams requests scoped credentials for an active backup/restore run.
type NodeBackupGrantParams struct {
	NodeID string `json:"node_id" audit:"keep"`
	RunID  string `json:"run_id" audit:"keep"`
	Kind   string `json:"kind" audit:"keep"` // "backup.run" | "backup.restore"
}

// NodeBackupGrantResult carries short-lived run-scoped backup parameters.
// For transfer_mode == "hub_relay", TargetSecretBase64 is always empty and
// TargetConfigJSON is empty so Spoke never receives external target credentials.
type NodeBackupGrantResult struct {
	RunID                   string `json:"run_id"`
	SnapshotID              string `json:"snapshot_id"`
	PolicyID                string `json:"policy_id"`
	SourceKind              string `json:"source_kind"`
	SourceSpecJSON          string `json:"source_spec_json"`
	TransferMode            string `json:"transfer_mode"`
	InstallationID          string `json:"installation_id"`
	ObjectKey               string `json:"object_key"`
	ManifestKey             string `json:"manifest_key"`
	PrevManifestSHA256      string `json:"prev_manifest_sha256"`
	CiphertextSHA256        string `json:"ciphertext_sha256,omitempty"`
	TargetKeyBase64         string `json:"target_key_base64"`
	TargetKind              string `json:"target_kind,omitempty"`
	TargetConfigJSON        string `json:"target_config_json,omitempty"`
	TargetNetworkScope      string `json:"target_network_scope,omitempty"`
	TargetConditionalCreate string `json:"target_conditional_create,omitempty"`
	TargetRetentionLockJSON string `json:"target_retention_lock_json,omitempty"`
	TargetSecretBase64      string `json:"target_secret_base64,omitempty"`
}

// NodeBackupReportParams reports Spoke backup/restore progress or completion.
type NodeBackupReportParams struct {
	NodeID             string `json:"node_id"`
	RunID              string `json:"run_id"`
	Kind               string `json:"kind"`  // "backup.run" | "backup.restore"
	Phase              string `json:"phase"` // "running" | "relay_ready" | "succeeded" | "failed" | "cancelled"
	RelayToken         string `json:"relay_token,omitempty"`
	SnapshotID         string `json:"snapshot_id,omitempty"`
	ObjectKey          string `json:"object_key,omitempty"`
	ManifestKey        string `json:"manifest_key,omitempty"`
	HeaderSHA256       string `json:"header_sha256,omitempty"`
	PayloadSHA256      string `json:"payload_sha256,omitempty"`
	ManifestSHA256     string `json:"manifest_sha256,omitempty"`
	PrevManifestSHA256 string `json:"prev_manifest_sha256,omitempty"`
	CiphertextSHA256   string `json:"ciphertext_sha256,omitempty"`
	CiphertextBytes    int64  `json:"ciphertext_bytes,omitempty"`
	ErrorCode          string `json:"error_code,omitempty"`
	ErrorDetail        string `json:"error_detail,omitempty"`
}
