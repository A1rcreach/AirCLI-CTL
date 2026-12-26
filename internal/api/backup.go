package api

import "encoding/json"

// BackupStatusResult reports backup module activation and health.
type BackupStatusResult struct {
	Activation        string  `json:"activation"` // "dormant" | "active"
	Health            *string `json:"health"`     // nil when dormant; "healthy"|"unverified"|"degraded" when active
	EnabledPolicies   int     `json:"enabled_policies"`
	TotalPolicies     int     `json:"total_policies"`
	TotalTargets      int     `json:"total_targets"`
	TotalSnapshots    int     `json:"total_snapshots"`
	VerifiedSnapshots int     `json:"verified_snapshots"`
	InflightRuns      int     `json:"inflight_runs"`
	RecoveryKeyActive bool    `json:"recovery_key_active"`
	RecoveryKeyFP     string  `json:"recovery_key_fp,omitempty"`
	InstallationID    string  `json:"installation_id"`
}

// BackupIDParams identifies one backup entity by ID.
type BackupIDParams struct {
	ID string `json:"id"`
}

// BackupTargetInfo is the read view of a backup storage target (write-only secrets omitted).
type BackupTargetInfo struct {
	ID                string          `json:"id"`
	Name              string          `json:"name"`
	Kind              string          `json:"kind"`
	NodeID            *string         `json:"node_id"`
	Config            json.RawMessage `json:"config"`
	SecretSet         bool            `json:"secret_set"`
	TargetKeySet      bool            `json:"target_key_set"`
	TransferMode      string          `json:"transfer_mode"`
	NetworkScope      string          `json:"network_scope"`
	ConditionalCreate string          `json:"conditional_create"`
	RetentionLock     json.RawMessage `json:"retention_lock"`
	Enabled           bool            `json:"enabled"`
	ProbeState        string          `json:"probe_state"`
	ProbeDetail       string          `json:"probe_detail"`
	ProbedAt          *int64          `json:"probed_at"`
	CreatedBy         string          `json:"created_by"`
	CreatedAt         int64           `json:"created_at"`
	UpdatedAt         int64           `json:"updated_at"`
}

// BackupTargetListResult lists backup targets.
type BackupTargetListResult struct {
	Targets []BackupTargetInfo `json:"targets"`
}

// BackupTargetCreateParams creates a new backup target. All behavioral fields are explicit.
type BackupTargetCreateParams struct {
	Name              string          `json:"name" audit:"keep"`
	Kind              string          `json:"kind" audit:"keep"`
	NodeID            string          `json:"node_id,omitempty" audit:"keep"`
	Config            json.RawMessage `json:"config" audit:"keep"`
	Secret            json.RawMessage `json:"secret,omitempty" audit:"drop"`
	GenerateTargetKey bool            `json:"generate_target_key" audit:"keep"`
	TransferMode      string          `json:"transfer_mode" audit:"keep"`
	NetworkScope      string          `json:"network_scope" audit:"keep"`
	ConditionalCreate string          `json:"conditional_create" audit:"keep"`
	RetentionLock     json.RawMessage `json:"retention_lock" audit:"keep"`
	Enabled           *bool           `json:"enabled" audit:"keep"`
}

// BackupTargetUpdateParams updates an existing backup target.
type BackupTargetUpdateParams struct {
	ID                string          `json:"id" audit:"keep"`
	Name              string          `json:"name" audit:"keep"`
	Config            json.RawMessage `json:"config" audit:"keep"`
	SecretAction      string          `json:"secret_action" audit:"keep"` // "keep" | "replace"
	Secret            json.RawMessage `json:"secret,omitempty" audit:"drop"`
	TransferMode      string          `json:"transfer_mode" audit:"keep"`
	NetworkScope      string          `json:"network_scope" audit:"keep"`
	ConditionalCreate string          `json:"conditional_create" audit:"keep"`
	RetentionLock     json.RawMessage `json:"retention_lock" audit:"keep"`
	Enabled           *bool           `json:"enabled" audit:"keep"`
}

// BackupTargetProbeResult summarizes a synchronous target connectivity probe.
type BackupTargetProbeResult struct {
	TargetID                   string `json:"target_id"`
	Reachable                  bool   `json:"reachable"`
	ConditionalCreateSupported bool   `json:"conditional_create_supported"`
	ObjectLockSupported        bool   `json:"object_lock_supported"`
	FsyncSupported             bool   `json:"fsync_supported"`
	ProbeState                 string `json:"probe_state"`
	Detail                     string `json:"detail"`
	ProbedAt                   int64  `json:"probed_at"`
}

// BackupRecoveryKeyInfo describes one persisted recovery public key.
type BackupRecoveryKeyInfo struct {
	ID            string `json:"id"`
	Fingerprint   string `json:"fingerprint"`
	Active        bool   `json:"active"`
	SnapshotCount int    `json:"snapshot_count"`
	CreatedBy     string `json:"created_by"`
	CreatedAt     int64  `json:"created_at"`
	RetiredAt     *int64 `json:"retired_at"`
}

// BackupRecoveryKeyStatusResult reports active and retired recovery keys.
type BackupRecoveryKeyStatusResult struct {
	Active *BackupRecoveryKeyInfo  `json:"active"`
	Keys   []BackupRecoveryKeyInfo `json:"keys"`
}

// BackupRecoveryKeyInitParams initiates or rotates a recovery key ceremony.
// If PubX25519B64 is provided (e.g. client/WebCrypto generated), the server
// never sees the private seed; otherwise the server transiently generates one
// and returns the one-time carrier before clearing memory.
type BackupRecoveryKeyInitParams struct {
	Format       string `json:"format"` // "bech32" | "mnemonic"
	PubX25519B64 string `json:"pub_x25519_b64,omitempty"`
}

// BackupRecoveryKeyInitResult returns a pending ceremony token and one-time carrier.
type BackupRecoveryKeyInitResult struct {
	PendingID     string `json:"pending_id"`
	Fingerprint   string `json:"fingerprint"`
	ConfirmHint   string `json:"confirm_hint"`
	Carrier       string `json:"carrier,omitempty"`
	PreviousKeyFP string `json:"previous_key_fp,omitempty"`
	PreviousSnaps int    `json:"previous_snapshots"`
}

// BackupRecoveryKeyConfirmParams commits a pending recovery key after verifying the code.
type BackupRecoveryKeyConfirmParams struct {
	PendingID string `json:"pending_id"`
	Code      string `json:"code"`
}

// BackupPolicyInfo is the read view of a declarative backup policy.
type BackupPolicyInfo struct {
	ID                    string          `json:"id"`
	Name                  string          `json:"name"`
	SourceKind            string          `json:"source_kind"`
	NodeID                *string         `json:"node_id"`
	SourceSpec            json.RawMessage `json:"source_spec"`
	TargetID              string          `json:"target_id"`
	ScheduleExpr          string          `json:"schedule_expr"`
	Timezone              string          `json:"timezone"`
	MisfirePolicy         string          `json:"misfire_policy"`
	Retention             json.RawMessage `json:"retention"`
	VerifyScheduleExpr    *string         `json:"verify_schedule_expr"`
	RestoreDrillDays      int             `json:"restore_drill_days"`
	FailureAlertThreshold int             `json:"failure_alert_threshold"`
	Enabled               bool            `json:"enabled"`
	NextRunAt             *int64          `json:"next_run_at"`
	NextVerifyAt          *int64          `json:"next_verify_at"`
	LastRunAt             *int64          `json:"last_run_at"`
	ConsecutiveFailures   int             `json:"consecutive_failures"`
	ChainHeadSHA256       string          `json:"chain_head_sha256"`
	CreatedBy             string          `json:"created_by"`
	CreatedAt             int64           `json:"created_at"`
	UpdatedAt             int64           `json:"updated_at"`
}

// BackupPolicyListResult lists backup policies.
type BackupPolicyListResult struct {
	Policies []BackupPolicyInfo `json:"policies"`
}

// BackupPolicyCreateParams creates a declarative backup policy.
type BackupPolicyCreateParams struct {
	Name                  string          `json:"name"`
	SourceKind            string          `json:"source_kind"`
	NodeID                *string         `json:"node_id,omitempty"`
	SourceSpec            json.RawMessage `json:"source_spec"`
	TargetID              string          `json:"target_id"`
	ScheduleExpr          string          `json:"schedule_expr"`
	Timezone              string          `json:"timezone"`
	MisfirePolicy         string          `json:"misfire_policy"`
	Retention             json.RawMessage `json:"retention"`
	VerifyScheduleExpr    *string         `json:"verify_schedule_expr"`
	RestoreDrillDays      *int            `json:"restore_drill_days"`
	FailureAlertThreshold *int            `json:"failure_alert_threshold"`
	Enabled               *bool           `json:"enabled"`
}

// BackupPolicyUpdateParams updates an existing backup policy.
type BackupPolicyUpdateParams struct {
	ID                    string          `json:"id"`
	Name                  string          `json:"name"`
	SourceSpec            json.RawMessage `json:"source_spec"`
	TargetID              string          `json:"target_id"`
	ScheduleExpr          string          `json:"schedule_expr"`
	Timezone              string          `json:"timezone"`
	MisfirePolicy         string          `json:"misfire_policy"`
	Retention             json.RawMessage `json:"retention"`
	VerifyScheduleExpr    *string         `json:"verify_schedule_expr"`
	RestoreDrillDays      *int            `json:"restore_drill_days"`
	FailureAlertThreshold *int            `json:"failure_alert_threshold"`
	Enabled               *bool           `json:"enabled"`
}

// BackupPolicyPreviewResult shows the next 5 scheduled trigger times and retention simulation.
type BackupPolicyPreviewResult struct {
	PolicyID  string   `json:"policy_id"`
	NextRuns  []int64  `json:"next_runs"`
	KeepIDs   []string `json:"keep_ids"`
	DeleteIDs []string `json:"delete_ids"`
	AnchorID  string   `json:"anchor_id,omitempty"`
}

// BackupRunStartParams manually triggers a policy backup run.
type BackupRunStartParams struct {
	PolicyID string `json:"policy_id"`
}

// BackupRunListParams filters backup run history.
type BackupRunListParams struct {
	PolicyID string `json:"policy_id,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

// BackupRunInfo describes one backup or verification run.
type BackupRunInfo struct {
	ID              string  `json:"id"`
	PolicyID        *string `json:"policy_id"`
	PolicyName      string  `json:"policy_name"`
	NodeID          *string `json:"node_id"`
	TriggerKind     string  `json:"trigger_kind"`
	ScheduledFor    *int64  `json:"scheduled_for"`
	State           string  `json:"state"`
	CancelRequested bool    `json:"cancel_requested"`
	StartedAt       *int64  `json:"started_at"`
	FinishedAt      *int64  `json:"finished_at"`
	BytesWritten    int64   `json:"bytes_written"`
	ErrorCode       string  `json:"error_code"`
	ErrorDetail     string  `json:"error_detail"`
	CreatedAt       int64   `json:"created_at"`
}

// BackupRunListResult lists backup runs.
type BackupRunListResult struct {
	Runs []BackupRunInfo `json:"runs"`
}

// BackupSnapshotListParams filters backup snapshots.
type BackupSnapshotListParams struct {
	PolicyID       string `json:"policy_id,omitempty"`
	IncludeDeleted bool   `json:"include_deleted,omitempty"`
}

// BackupSnapshotInfo describes one backup snapshot.
type BackupSnapshotInfo struct {
	ID                 string  `json:"id"`
	PolicyID           string  `json:"policy_id"`
	TargetID           string  `json:"target_id"`
	RunID              string  `json:"run_id"`
	ObjectKey          string  `json:"object_key"`
	ManifestKey        string  `json:"manifest_key"`
	ManifestSHA256     string  `json:"manifest_sha256"`
	PrevManifestSHA256 string  `json:"prev_manifest_sha256"`
	CiphertextSHA256   string  `json:"ciphertext_sha256"`
	CiphertextBytes    int64   `json:"ciphertext_bytes"`
	EnvelopeKind       string  `json:"envelope_kind"`
	RecoveryKeyFP      *string `json:"recovery_key_fp"`
	VerifyState        string  `json:"verify_state"`
	VerifiedAt         *int64  `json:"verified_at"`
	Pinned             bool    `json:"pinned"`
	CreatedAt          int64   `json:"created_at"`
	DeletedAt          *int64  `json:"deleted_at"`
	TombstoneKey       *string `json:"tombstone_key"`
}

// BackupSnapshotListResult lists backup snapshots.
type BackupSnapshotListResult struct {
	Snapshots []BackupSnapshotInfo `json:"snapshots"`
}

// BackupSnapshotDrillReportParams reports an offline CLI recovery drill outcome.
type BackupSnapshotDrillReportParams struct {
	ID     string `json:"id"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}
