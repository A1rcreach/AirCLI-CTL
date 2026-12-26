package port

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
)

// Algebraic BlobStore error categories for deterministic retry and reporting.
var (
	ErrBlobTransient    = errors.New("blobstore: transient error")
	ErrBlobPermanent    = errors.New("blobstore: permanent error")
	ErrBlobPrecondition = errors.New("blobstore: precondition failed")
	ErrBlobLocked       = errors.New("blobstore: object locked")
	ErrBlobCorrupt      = errors.New("blobstore: integrity mismatch")
)

// ObjectMeta describes a stored backup object.
type ObjectMeta struct {
	Key          string
	Size         int64
	SHA256       string
	ETag         string
	LastModified int64
}

// BlobRetention attaches per-object retention lock headers when supported.
type BlobRetention struct {
	Mode        string // "governance" or "compliance"
	RetainUntil time.Time
}

// PutOptions controls write semantics on BlobStore.PutStream.
type PutOptions struct {
	CreateOnly bool
	Retention  *BlobRetention
}

// IncompleteUpload identifies an unfinished multipart or staged upload.
type IncompleteUpload struct {
	Key         string
	UploadID    string
	InitiatedAt time.Time
}

// BlobCapabilities declares static, protocol-level guarantees of a BlobStore
// implementation (distinct from ProbeReport, which tests live reachability).
type BlobCapabilities struct {
	// AtomicCreateOnly is true only when PutStream(..., PutOptions{CreateOnly: true})
	// is enforced atomically by the underlying storage protocol (e.g., S3
	// If-None-Match: * or POSIX renameat2(RENAME_NOREPLACE)). Backends whose
	// CreateOnly relies on non-atomic stat+rename (such as SFTP) MUST report
	// false rather than pretending to be atomic.
	AtomicCreateOnly bool
}

// ProbeReport summarizes a synchronous target connectivity and capability check.
type ProbeReport struct {
	Reachable                  bool
	ConditionalCreateSupported bool
	ObjectLockSupported        bool
	FsyncSupported             bool
	Detail                     string
}

// CheckCreateOnly rejects a CreateOnly write when the backend cannot enforce
// it atomically. Callers that require atomic conditional create must invoke
// this before starting the upload stream. Best-effort CreateOnly on a
// non-atomic backend remains available when the caller does not set CreateOnly.
func CheckCreateOnly(store BlobStore, opts PutOptions) error {
	if opts.CreateOnly && !store.Capabilities().AtomicCreateOnly {
		return fmt.Errorf("%w: target backend does not support atomic conditional create (set conditional_create=unsupported to allow best-effort writes)", ErrBlobPermanent)
	}
	return nil
}

// BlobStore is the target storage port implemented by s3, sftp, and filesystem.
type BlobStore interface {
	Capabilities() BlobCapabilities
	PutStream(ctx context.Context, key string, r io.Reader, opts PutOptions) (ObjectMeta, error)
	GetStream(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error)
	Head(ctx context.Context, key string) (meta ObjectMeta, found bool, err error)
	List(ctx context.Context, prefix string) iter.Seq2[ObjectMeta, error]
	Delete(ctx context.Context, key string) error
	ListIncompleteUploads(ctx context.Context, prefix string) ([]IncompleteUpload, error)
	AbortUpload(ctx context.Context, u IncompleteUpload) error
	Probe(ctx context.Context) (ProbeReport, error)
}

// StoreMiddleware wraps a BlobStore with cross-cutting behavior.
type StoreMiddleware func(BlobStore) BlobStore

// BlobStoreFactory constructs a BlobStore for a target and its opened secret.
type BlobStoreFactory interface {
	Open(ctx context.Context, target dbackup.Target, secret []byte) (BlobStore, error)
}

// AuditAnchor records the audit chain tail inside a Hub snapshot.
type AuditAnchor struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// ACBKEnvelope is one key-wrapping envelope in an ACBK header.
type ACBKEnvelope struct {
	Kind        string `json:"kind"`
	RecipientFP string `json:"recipient_fp,omitempty"`
	EphPub      string `json:"eph_pub,omitempty"`
	KeyFP       string `json:"key_fp,omitempty"`
	Nonce       string `json:"nonce"`
	Sealed      string `json:"sealed"`
}

// ACBKHeader is the canonical header of an encrypted backup container.
type ACBKHeader struct {
	Format         string         `json:"format"`
	Version        int            `json:"version"`
	SnapshotID     string         `json:"snapshot_id"`
	PolicyID       string         `json:"policy_id"`
	SourceKind     string         `json:"source_kind"`
	NodeID         *string        `json:"node_id"`
	CreatedAt      int64          `json:"created_at"`
	Compression    string         `json:"compression"`
	AEAD           string         `json:"aead"`
	ChunkSize      int            `json:"chunk_size"`
	StreamSalt     string         `json:"stream_salt"`
	NoncePrefix    string         `json:"nonce_prefix"`
	InstallationID string         `json:"installation_id"`
	SchemaIdentity *string        `json:"schema_identity"`
	AuditAnchor    *AuditAnchor   `json:"audit_anchor"`
	Envelopes      []ACBKEnvelope `json:"envelopes"`
}

// ACBKManifest is the sidecar manifest object chained per (target, policy).
type ACBKManifest struct {
	SnapshotID         string `json:"snapshot_id"`
	PolicyID           string `json:"policy_id"`
	ObjectKey          string `json:"object_key"`
	HeaderSHA256       string `json:"header_sha256"`
	PayloadSHA256      string `json:"payload_sha256"`
	CiphertextSHA256   string `json:"ciphertext_sha256"`
	CiphertextBytes    int64  `json:"ciphertext_bytes"`
	CreatedAt          int64  `json:"created_at"`
	PrevManifestSHA256 string `json:"prev_manifest_sha256"`
}

// ACBKTombstone records an intentional retention or manual deletion in the chain.
type ACBKTombstone struct {
	SnapshotID         string `json:"snapshot_id"`
	PolicyID           string `json:"policy_id"`
	ManifestSHA256     string `json:"manifest_sha256"`
	PrevManifestSHA256 string `json:"prev_manifest_sha256"`
	Reason             string `json:"reason"`
	DeletedAt          int64  `json:"deleted_at"`
}

// HubEncodeParams holds inputs for sealing a Hub self-backup stream.
type HubEncodeParams struct {
	SnapshotID     string
	PolicyID       string
	CreatedAt      int64
	InstallationID string
	SchemaIdentity string
	AuditAnchor    AuditAnchor
	RecoveryPub    []byte
	RecoveryFP     string
	MasterKeyRaw   []byte
	MasterKeyID    string
}

// HubEncodeResult summarizes the encoded stream after completion.
type HubEncodeResult struct {
	HeaderSHA256     string
	PayloadSHA256    string
	CiphertextSHA256 string
	CiphertextBytes  int64
}

// ServiceEncodeParams holds inputs for sealing a Spoke service or host_paths snapshot.
type ServiceEncodeParams struct {
	SnapshotID     string
	PolicyID       string
	SourceKind     string
	NodeID         string
	CreatedAt      int64
	InstallationID string
	TargetKey      []byte // 32-byte target_key_sealed plaintext
}

// ServiceDecodeResult holds the decrypted service/host_paths snapshot metadata.
type ServiceDecodeResult struct {
	Header        ACBKHeader
	HeaderSHA256  string
	PayloadSHA256 string
}

// BackupCodec encodes, inspects, and verifies encrypted backup containers.
type BackupCodec interface {
	EncodeHubStream(w io.Writer, r io.Reader, p HubEncodeParams) (HubEncodeResult, error)
	EncodeServiceStream(w io.Writer, r io.Reader, p ServiceEncodeParams) (HubEncodeResult, error)
	DecodeServiceStream(r io.Reader, w io.Writer, targetKey []byte) (ServiceDecodeResult, error)
	DecodeServiceToTempFile(r io.Reader, targetKey []byte, tempDir string) (string, error)
	VerifyCiphertextStream(r io.Reader) (ACBKHeader, string, string, int64, error)
	MarshalManifest(m ACBKManifest) ([]byte, string, error)
	UnmarshalManifest(raw []byte) (ACBKManifest, error)
	MarshalTombstone(t ACBKTombstone) ([]byte, error)
	UnmarshalTombstone(raw []byte) (ACBKTombstone, error)
}

// HostBackupStreamRequest asks the host agent to stream a deterministic tar
// for a service or whitelisted host_paths without touching local .tar.gz files.
type HostBackupStreamRequest struct {
	SourceKind  string
	ServiceName string
	Mounts      []string
	Paths       []string
}

// HostRestoreStreamRequest asks the host agent to restore a decrypted tar
// stream into a docker container, systemd service directory, or host paths.
type HostRestoreStreamRequest struct {
	SourceKind  string
	ServiceName string
	Mounts      []string
	CreateJSON  []byte // optional remapped docker create spec
}

// HostBackupStreamer streams deterministic tar payloads to and from the local
// host agent via state.backup.stream and state.restore.stream.
type HostBackupStreamer interface {
	StreamBackup(ctx context.Context, req HostBackupStreamRequest) (io.ReadCloser, error)
	StreamRestore(ctx context.Context, req HostRestoreStreamRequest, r io.Reader) (newContainerID string, err error)
}

// BackupWorkItem is a credential-free backup or restore work item offered to a
// Spoke on heartbeat.
type BackupWorkItem struct {
	ID       string
	Kind     string // "backup.run" or "backup.restore"
	JobID    string
	MetaJSON string
}

// BackupGrant is the short-lived, run-scoped credential bundle returned by
// node.session.backup.grant. For hub_relay, TargetSecret is always nil and
// TargetConfigJSON is empty (Spoke never sees external target credentials).
type BackupGrant struct {
	RunID              string
	SnapshotID         string
	PolicyID           string
	SourceKind         string
	SourceSpecJSON     string
	TransferMode       string
	InstallationID     string
	ObjectKey          string
	ManifestKey        string
	PrevManifestSHA256 string
	CiphertextSHA256   string // set for restore grants
	TargetKey          []byte // 32B symmetric key; caller must clear
	// Populated ONLY when TransferMode == "direct":
	TargetKind              string
	TargetConfigJSON        string
	TargetNetworkScope      string
	TargetConditionalCreate string
	TargetRetentionLockJSON string
	TargetSecret            []byte // caller must clear; nil for hub_relay and filesystem
}

// BackupNodeReport is reported by a Spoke via node.session.backup.report.
type BackupNodeReport struct {
	RunID              string
	Kind               string // "backup.run" or "backup.restore"
	Phase              string // "running" | "relay_ready" | "succeeded" | "failed" | "cancelled"
	RelayToken         string
	SnapshotID         string
	ObjectKey          string
	ManifestKey        string
	HeaderSHA256       string
	PayloadSHA256      string
	ManifestSHA256     string
	PrevManifestSHA256 string
	CiphertextSHA256   string
	CiphertextBytes    int64
	ErrorCode          string
	ErrorDetail        string
}

// BackupNodeBridge connects node.Module (Hub session/heartbeat) to backup.Module
// without cross-module imports.
type BackupNodeBridge interface {
	PendingBackupWork(ctx context.Context, nodeID string) ([]BackupWorkItem, error)
	HandleBackupGrant(ctx context.Context, nodeID, runID, kind string) (BackupGrant, error)
	HandleBackupReport(ctx context.Context, nodeID string, rep BackupNodeReport) error
	// ResetSpokeDispatch clears sticky dispatched flags for nodeID so a rebuilt
	// session can re-offer unfinished (not-yet-granted) backup/restore work.
	ResetSpokeDispatch(nodeID string)
}

// NodeStreamRelay allows backup.Module to pull/push ciphertext over existing
// StreamBlob (0x05) tunnels without importing control/app/node.
type NodeStreamRelay interface {
	IsNodeOnline(nodeID string) bool
	PullBackupBlob(ctx context.Context, nodeID, runID, token, expectedSHA string, dst io.Writer) (int64, string, error)
	PushRestoreBlob(ctx context.Context, nodeID, restoreID, token, expectedSHA string, size int64, src io.Reader) (int64, string, error)
}

// ServiceBackupRequest triggers a manual ACBK backup for a service via its policy.
type ServiceBackupRequest struct {
	ServiceName string
	PolicyID    string
	Mounts      []string
}

// ServiceBackupResult summarizes a completed manual service backup.
type ServiceBackupResult struct {
	RunID           string
	SnapshotID      string
	ObjectKey       string
	CiphertextBytes int64
}

// ServiceRestoreRequest restores an ACBK snapshot into a service.
type ServiceRestoreRequest struct {
	ServiceName string
	SnapshotID  string
	Mounts      []string
	CreateJSON  []byte // non-nil when remapped container rebuild is requested
}

// ServiceRestoreResult summarizes a completed service restore.
type ServiceRestoreResult struct {
	SnapshotID     string
	NewContainerID string
}

// ServiceBackupRunner connects service.Module to backup.Module for unified ACBK
// service.backup and service.restore.
type ServiceBackupRunner interface {
	RunServiceBackup(ctx context.Context, req ServiceBackupRequest) (ServiceBackupResult, error)
	RunServiceRestore(ctx context.Context, req ServiceRestoreRequest) (ServiceRestoreResult, error)
}

// RecoveryKeyCodec generates and formats offline X25519 recovery keys.
type RecoveryKeyCodec interface {
	Generate() (seed []byte, pub []byte, fp string, err error)
	EncodeBech32(seed []byte) (string, error)
	EncodeMnemonic(seed []byte) (string, error)
	WrapPassphrase(seed []byte, passphrase []byte) (string, error)
}

// MasterKeySnapshotReader reads the active ctl-master bytes matching masterKeyID
// for Hub self-backup sealing, refusing unpromoted rotation windows.
type MasterKeySnapshotReader interface {
	ReadForBackup(masterKeyID string) ([]byte, error)
}

// HubDBInfo is returned by HubSnapshotter.VerifySnapshotDB.
type HubDBInfo struct {
	InstallationID string
	MasterKeyID    string
	SchemaIdentity string
	AuditAnchor    AuditAnchor
}

// HubSnapshotter provides host-side snapshot, preflight, and local DB verification
// capabilities for Hub control-plane self-backups.
type HubSnapshotter interface {
	Snapshot(ctx context.Context, dst string) error
	VerifySnapshotDB(ctx context.Context, dbPath string) (HubDBInfo, error)
	DBSizeBytes() (int64, error)
	AvailableBytes(dir string) (int64, error)
	ServiceConfigPath() string
	TempDir() string
}

// BackupRepo is the persistence port for backup tables.
// RunPatch holds optional column updates applied atomically during
// BackupRepo.TransitionBackupRun.
type RunPatch struct {
	StartedAt    *int64
	FinishedAt   *int64
	BytesWritten int64
	ErrorCode    string
	ErrorDetail  string
}

type BackupRepo interface {
	BackupStartupState() (dbackup.StartupState, error)
	InstallationID() (string, error)

	ActiveRecoveryKey() (dbackup.RecoveryKey, bool, error)
	ListRecoveryKeys() ([]dbackup.RecoveryKey, error)
	InsertRecoveryKey(k dbackup.RecoveryKey) error
	RetireActiveRecoveryKeys(at int64) error
	CountSnapshotsByRecoveryFP(fp string) (int, error)

	ListBackupTargets() ([]dbackup.Target, error)
	GetBackupTarget(id string) (dbackup.Target, bool, error)
	InsertBackupTarget(t dbackup.Target) error
	UpdateBackupTarget(t dbackup.Target) error
	UpdateBackupTargetProbe(id string, state dbackup.ProbeState, detail string, at int64) error
	DeleteBackupTarget(id string) error

	ListBackupPolicies() ([]dbackup.Policy, error)
	ListBackupPoliciesByTarget(targetID string) ([]dbackup.Policy, error)
	GetBackupPolicy(id string) (dbackup.Policy, bool, error)
	InsertBackupPolicy(p dbackup.Policy) error
	UpdateBackupPolicy(p dbackup.Policy) error
	SetBackupPolicyEnabled(id string, enabled bool, nextRunAt, nextVerifyAt *int64, updatedAt int64) error
	UpdateBackupPolicyAfterRun(id string, lastRunAt int64, nextRunAt *int64, consecutiveFailures int, chainHead string, updatedAt int64) error
	UpdateBackupPolicySchedule(id string, nextRunAt, nextVerifyAt *int64, updatedAt int64) error
	UpdateBackupPolicyChainAnchor(id, chainAnchor string, updatedAt int64) error
	DeleteBackupPolicy(id string) error

	InsertBackupRun(r dbackup.Run) error
	GetBackupRun(id string) (dbackup.Run, bool, error)
	ListBackupRuns(policyID string, limit int) ([]dbackup.Run, error)
	ListActiveBackupRuns() ([]dbackup.Run, error)
	TransitionBackupRun(id, leaseToken string, ev dbackup.RunEvent, patch RunPatch) (bool, error)
	RequestBackupRunCancel(id string) (bool, error)
	RecoverAllInflightBackupRuns(now int64) ([]dbackup.Run, error)
	RecoverOrphanBackupRuns(now int64) ([]dbackup.Run, error)

	AcquireBackupLease(l dbackup.Lease) (bool, error)
	RenewBackupLease(policyID, leaseToken string, leasedUntil int64) (bool, error)
	ReleaseBackupLease(policyID, leaseToken string) error

	InsertBackupSnapshot(s dbackup.Snapshot) error
	GetBackupSnapshot(id string) (dbackup.Snapshot, bool, error)
	ListBackupSnapshots(policyID string, includeDeleted bool) ([]dbackup.Snapshot, error)
	TransitionBackupSnapshotVerify(id string, to dbackup.VerifyState, verifiedAt int64) (bool, error)
	SetBackupSnapshotPinned(id string, pinned bool) error
	MarkBackupSnapshotDeleted(id string, deletedAt int64, tombstoneKey string) error
	ClearBackupSnapshotTombstone(id string) error
}
