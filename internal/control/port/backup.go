package port

import (
	"context"
	"errors"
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

// ProbeReport summarizes a synchronous target connectivity and capability check.
type ProbeReport struct {
	Reachable                  bool
	ConditionalCreateSupported bool
	ObjectLockSupported        bool
	FsyncSupported             bool
	Detail                     string
}

// BlobStore is the target storage port implemented by s3, sftp, and filesystem.
type BlobStore interface {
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

// BackupCodec encodes, inspects, and verifies encrypted backup containers.
type BackupCodec interface {
	EncodeHubStream(w io.Writer, r io.Reader, p HubEncodeParams) (HubEncodeResult, error)
	VerifyCiphertextStream(r io.Reader) (ACBKHeader, string, string, int64, error)
	MarshalManifest(m ACBKManifest) ([]byte, string, error)
	UnmarshalManifest(raw []byte) (ACBKManifest, error)
	MarshalTombstone(t ACBKTombstone) ([]byte, error)
	UnmarshalTombstone(raw []byte) (ACBKTombstone, error)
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
	DeleteBackupPolicy(id string) error

	InsertBackupRun(r dbackup.Run) error
	GetBackupRun(id string) (dbackup.Run, bool, error)
	ListBackupRuns(policyID string, limit int) ([]dbackup.Run, error)
	UpdateBackupRunState(id, leaseToken string, state dbackup.RunState, startedAt, finishedAt *int64, bytesWritten int64, errCode, errDetail string) (bool, error)
	RequestBackupRunCancel(id string) (bool, error)
	RecoverAllInflightBackupRuns(now int64) ([]dbackup.Run, error)
	RecoverOrphanBackupRuns(now int64) ([]dbackup.Run, error)

	AcquireBackupLease(l dbackup.Lease) (bool, error)
	RenewBackupLease(policyID, leaseToken string, leasedUntil int64) (bool, error)
	ReleaseBackupLease(policyID, leaseToken string) error

	InsertBackupSnapshot(s dbackup.Snapshot) error
	GetBackupSnapshot(id string) (dbackup.Snapshot, bool, error)
	ListBackupSnapshots(policyID string, includeDeleted bool) ([]dbackup.Snapshot, error)
	UpdateBackupSnapshotVerify(id string, state dbackup.VerifyState, verifiedAt int64) error
	SetBackupSnapshotPinned(id string, pinned bool) error
	MarkBackupSnapshotDeleted(id string, deletedAt int64, tombstoneKey string) error
}
