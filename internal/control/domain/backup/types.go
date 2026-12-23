// Package backup holds the pure domain model, validation rules, run/verify
// state transitions, and retention evaluation for AirCreach declarative backups.
package backup

import "time"

// ActivationState reports whether the backup scheduler is dormant or active.
type ActivationState string

const (
	ActivationDormant ActivationState = "dormant"
	ActivationActive  ActivationState = "active"
)

// HealthState is only defined when ActivationState is ActivationActive.
type HealthState string

const (
	HealthHealthy    HealthState = "healthy"
	HealthUnverified HealthState = "unverified"
	HealthDegraded   HealthState = "degraded"
)

// TargetKind discriminates remote and local backup storage backends.
type TargetKind string

const (
	TargetS3         TargetKind = "s3"
	TargetSFTP       TargetKind = "sftp"
	TargetFilesystem TargetKind = "filesystem"
)

// TransferMode controls how Spoke backups reach the target (no fallback).
type TransferMode string

const (
	TransferDirect   TransferMode = "direct"
	TransferHubRelay TransferMode = "hub_relay"
)

// NetworkScope controls whether private RFC1918/ULA addresses are permitted.
type NetworkScope string

const (
	NetworkPublic         NetworkScope = "public"
	NetworkPrivateAllowed NetworkScope = "private_allowed"
)

// ConditionalCreate declares whether the target enforces create-only writes.
type ConditionalCreate string

const (
	ConditionalRequired    ConditionalCreate = "required"
	ConditionalUnsupported ConditionalCreate = "unsupported"
)

// ProbeState records the last target probe outcome.
type ProbeState string

const (
	ProbeUnprobed ProbeState = "unprobed"
	ProbePassed   ProbeState = "passed"
	ProbeFailed   ProbeState = "failed"
)

// SourceKind discriminates what is backed up.
type SourceKind string

const (
	SourceHubControl        SourceKind = "hub_control"
	SourceServiceDocker     SourceKind = "service_docker"
	SourceServiceSystemdDir SourceKind = "service_systemd_dir"
	SourceHostPaths         SourceKind = "host_paths"
)

// MisfirePolicy decides how missed scheduled triggers are handled.
type MisfirePolicy string

const (
	MisfireSkip    MisfirePolicy = "skip"
	MisfireRunOnce MisfirePolicy = "run_once"
)

// TriggerKind classifies how a run was initiated.
type TriggerKind string

const (
	TriggerScheduled TriggerKind = "scheduled"
	TriggerManual    TriggerKind = "manual"
	TriggerVerify    TriggerKind = "verify"
)

// RunState is the lifecycle state of a backup or verification run.
type RunState string

const (
	RunPending     RunState = "pending"
	RunRunning     RunState = "running"
	RunSucceeded   RunState = "succeeded"
	RunFailed      RunState = "failed"
	RunCancelled   RunState = "cancelled"
	RunInterrupted RunState = "interrupted"
	RunSkipped     RunState = "skipped"
)

// RunEvent drives deterministic RunState transitions.
type RunEvent string

const (
	EventStart     RunEvent = "start"
	EventSucceed   RunEvent = "succeed"
	EventFail      RunEvent = "fail"
	EventCancel    RunEvent = "cancel"
	EventInterrupt RunEvent = "interrupt"
	EventSkip      RunEvent = "skip"
)

// VerifyState tracks the two-stage verification level of a snapshot.
type VerifyState string

const (
	VerifyUnverified VerifyState = "unverified"
	VerifyIntegrity  VerifyState = "verified_integrity"
	VerifyRestore    VerifyState = "verified_restore"
	VerifyFailed     VerifyState = "verify_failed"
)

// EnvelopeKind discriminates how a snapshot DEK is wrapped.
type EnvelopeKind string

const (
	EnvelopeRecoveryX25519 EnvelopeKind = "recovery_x25519"
	EnvelopeTargetKey      EnvelopeKind = "target_key"
)

// SecretAction explicitly declares how a write-only target secret is updated.
type SecretAction string

const (
	SecretKeep    SecretAction = "keep"
	SecretReplace SecretAction = "replace"
)

// S3Config is the non-secret configuration of an S3-compatible target.
type S3Config struct {
	Endpoint   string `json:"endpoint"`
	Bucket     string `json:"bucket"`
	Region     string `json:"region"`
	Prefix     string `json:"prefix"`
	Addressing string `json:"addressing"` // "virtual" or "path"
}

// S3Secret is the write-only credential bundle of an S3-compatible target.
type S3Secret struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
}

// SFTPConfig is the non-secret configuration of an SFTP target.
type SFTPConfig struct {
	Host        string   `json:"host"`
	Port        int      `json:"port"`
	Username    string   `json:"username"`
	Path        string   `json:"path"`
	Prefix      string   `json:"prefix"`
	HostKeyPins []string `json:"host_key_pins"`
	Auth        string   `json:"auth"` // "private_key" or "password"
}

// SFTPSecret is the write-only credential bundle of an SFTP target.
type SFTPSecret struct {
	Auth       string `json:"auth"` // "private_key" or "password"
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
	Password   string `json:"password,omitempty"`
}

// FilesystemConfig is the configuration of an explicit local/mounted directory target.
type FilesystemConfig struct {
	Path   string `json:"path"`
	Prefix string `json:"prefix"`
}

// RetentionLockConfig declares target-side immutability behavior.
type RetentionLockConfig struct {
	Mode     string `json:"mode"`                // "none" | "s3_object_lock" | "provider_managed"
	LockMode string `json:"lock_mode,omitempty"` // "governance" | "compliance"
	Days     int    `json:"days,omitempty"`
}

// SourceSpec describes the backup source for a policy.
type SourceSpec struct {
	ServiceName string   `json:"service_name,omitempty"`
	Mounts      []string `json:"mounts,omitempty"`
	Paths       []string `json:"paths,omitempty"`
}

// RecoveryKey is a persisted X25519 recovery public key on the Hub.
type RecoveryKey struct {
	ID          string
	Fingerprint string
	PubX25519   []byte
	Active      bool
	CreatedBy   string
	CreatedAt   int64
	RetiredAt   *int64
}

// Target is a persisted backup storage target.
type Target struct {
	ID                string
	Name              string
	Kind              TargetKind
	NodeID            *string
	ConfigJSON        string
	SecretSealed      []byte
	TargetKeySealed   []byte
	TransferMode      TransferMode
	NetworkScope      NetworkScope
	ConditionalCreate ConditionalCreate
	RetentionLockJSON string
	Enabled           bool
	ProbeState        ProbeState
	ProbeDetail       string
	ProbedAt          *int64
	CreatedBy         string
	CreatedAt         int64
	UpdatedAt         int64
}

// Policy is a persisted declarative backup policy.
type Policy struct {
	ID                    string
	Name                  string
	SourceKind            SourceKind
	NodeID                *string
	SourceSpecJSON        string
	TargetID              string
	ScheduleExpr          string
	Timezone              string
	MisfirePolicy         MisfirePolicy
	RetentionJSON         string
	VerifyScheduleExpr    *string
	RestoreDrillDays      int
	FailureAlertThreshold int
	Enabled               bool
	NextRunAt             *int64
	NextVerifyAt          *int64
	LastRunAt             *int64
	ConsecutiveFailures   int
	ChainHeadSHA256       string
	ChainAnchorSHA256     string
	CreatedBy             string
	CreatedAt             int64
	UpdatedAt             int64
}

// Run is a single backup or verification execution record.
type Run struct {
	ID              string
	PolicyID        *string
	PolicyName      string
	NodeID          *string
	TriggerKind     TriggerKind
	ScheduledFor    *int64
	State           RunState
	CancelRequested bool
	LeaseToken      string
	StartedAt       *int64
	FinishedAt      *int64
	BytesWritten    int64
	ErrorCode       string
	ErrorDetail     string
	CreatedAt       int64
}

// Snapshot is a persisted encrypted backup snapshot record.
type Snapshot struct {
	ID                 string
	PolicyID           string
	TargetID           string
	RunID              string
	ObjectKey          string
	ManifestKey        string
	ManifestSHA256     string
	PrevManifestSHA256 string
	CiphertextSHA256   string
	CiphertextBytes    int64
	EnvelopeKind       EnvelopeKind
	RecoveryKeyFP      *string
	VerifyState        VerifyState
	VerifiedAt         *int64
	Pinned             bool
	CreatedAt          int64
	DeletedAt          *int64
	TombstoneKey       *string
}

// RetentionID implements Item.
func (s Snapshot) RetentionID() string { return s.ID }

// CreatedAtTime implements Item.
func (s Snapshot) CreatedAtTime() time.Time { return time.Unix(s.CreatedAt, 0).UTC() }

// Verified implements Item.
func (s Snapshot) Verified() bool {
	return s.VerifyState == VerifyIntegrity || s.VerifyState == VerifyRestore
}

// IsPinned implements Item.
func (s Snapshot) IsPinned() bool { return s.Pinned }

// Lease is the single-flight lease for a policy run.
type Lease struct {
	PolicyID    string
	RunID       string
	LeaseToken  string
	LeasedUntil int64
}

// StartupState summarizes backup activation and crash-recovery state at boot.
type StartupState struct {
	EnabledCount int
	HasOrphans   bool
}
