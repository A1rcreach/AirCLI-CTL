package backup

import (
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/schedule"
)

// ValidatePrefix validates a user-supplied object key prefix.
// Empty prefix is allowed; non-empty prefixes may only contain [A-Za-z0-9._/-]
// with no leading/trailing slash, no empty segments, and no ".." segments.
func ValidatePrefix(p string) error {
	if p == "" {
		return nil
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return fault.New(fault.Invalid, "prefix must not start or end with '/'")
	}
	for _, r := range p {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' || r == '/') {
			return fault.New(fault.Invalid, "prefix contains disallowed character %q", r)
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fault.New(fault.Invalid, "prefix contains invalid path segment %q", seg)
		}
	}
	return nil
}

// ParseS3Config decodes and validates an S3Config JSON payload.
func ParseS3Config(raw string) (S3Config, error) {
	var cfg S3Config
	if err := jsonstrict.Decode([]byte(raw), &cfg); err != nil {
		return cfg, fault.New(fault.Invalid, "s3 target config: %v", err)
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return cfg, fault.New(fault.Invalid, "s3 endpoint is required")
	}
	if strings.TrimSpace(cfg.Bucket) == "" {
		return cfg, fault.New(fault.Invalid, "s3 bucket is required")
	}
	if strings.TrimSpace(cfg.Region) == "" {
		return cfg, fault.New(fault.Invalid, "s3 region is required")
	}
	if cfg.Addressing != "virtual" && cfg.Addressing != "path" {
		return cfg, fault.New(fault.Invalid, "s3 addressing must be 'virtual' or 'path'")
	}
	if err := ValidatePrefix(cfg.Prefix); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// ParseS3Secret decodes and validates an S3Secret JSON payload.
func ParseS3Secret(raw []byte) (S3Secret, error) {
	var sec S3Secret
	if err := jsonstrict.Decode(raw, &sec); err != nil {
		return sec, fault.New(fault.Invalid, "s3 secret: %v", err)
	}
	if sec.AccessKeyID == "" || sec.SecretAccessKey == "" {
		return sec, fault.New(fault.Invalid, "s3 access_key_id and secret_access_key are required")
	}
	return sec, nil
}

// ParseSFTPConfig decodes and validates an SFTPConfig JSON payload.
func ParseSFTPConfig(raw string) (SFTPConfig, error) {
	var cfg SFTPConfig
	if err := jsonstrict.Decode([]byte(raw), &cfg); err != nil {
		return cfg, fault.New(fault.Invalid, "sftp target config: %v", err)
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return cfg, fault.New(fault.Invalid, "sftp host is required")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return cfg, fault.New(fault.Invalid, "sftp port must be in 1..65535")
	}
	if strings.TrimSpace(cfg.Username) == "" {
		return cfg, fault.New(fault.Invalid, "sftp username is required")
	}
	if !strings.HasPrefix(cfg.Path, "/") || strings.Contains(cfg.Path, "\x00") {
		return cfg, fault.New(fault.Invalid, "sftp path must be an absolute path")
	}
	if len(cfg.HostKeyPins) == 0 {
		return cfg, fault.New(fault.Invalid, "sftp host_key_pins must contain at least one SHA-256 fingerprint")
	}
	for _, pin := range cfg.HostKeyPins {
		if strings.TrimSpace(pin) == "" {
			return cfg, fault.New(fault.Invalid, "sftp host_key_pins must not contain empty entries")
		}
	}
	if cfg.Auth != "private_key" && cfg.Auth != "password" {
		return cfg, fault.New(fault.Invalid, "sftp auth must be 'private_key' or 'password'")
	}
	if err := ValidatePrefix(cfg.Prefix); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// ParseSFTPSecret decodes and validates an SFTPSecret JSON payload against auth.
func ParseSFTPSecret(raw []byte, auth string) (SFTPSecret, error) {
	var sec SFTPSecret
	if err := jsonstrict.Decode(raw, &sec); err != nil {
		return sec, fault.New(fault.Invalid, "sftp secret: %v", err)
	}
	if sec.Auth != auth {
		return sec, fault.New(fault.Invalid, "sftp secret auth %q does not match config auth %q", sec.Auth, auth)
	}
	switch sec.Auth {
	case "private_key":
		if strings.TrimSpace(sec.PrivateKey) == "" {
			return sec, fault.New(fault.Invalid, "sftp private_key is required")
		}
	case "password":
		if sec.Password == "" {
			return sec, fault.New(fault.Invalid, "sftp password is required")
		}
	default:
		return sec, fault.New(fault.Invalid, "sftp auth must be 'private_key' or 'password'")
	}
	return sec, nil
}

// ParseFilesystemConfig decodes and validates a FilesystemConfig JSON payload.
func ParseFilesystemConfig(raw string) (FilesystemConfig, error) {
	var cfg FilesystemConfig
	if err := jsonstrict.Decode([]byte(raw), &cfg); err != nil {
		return cfg, fault.New(fault.Invalid, "filesystem target config: %v", err)
	}
	if !strings.HasPrefix(cfg.Path, "/") || strings.Contains(cfg.Path, "\x00") {
		return cfg, fault.New(fault.Invalid, "filesystem path must be an absolute path")
	}
	if path.Clean(cfg.Path) == "/" {
		return cfg, fault.New(fault.Invalid, "filesystem path must not be '/'")
	}
	if err := ValidatePrefix(cfg.Prefix); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// ParseRetentionLock decodes and validates RetentionLockConfig.
func ParseRetentionLock(raw string, kind TargetKind) (RetentionLockConfig, error) {
	var cfg RetentionLockConfig
	if err := jsonstrict.Decode([]byte(raw), &cfg); err != nil {
		return cfg, fault.New(fault.Invalid, "retention_lock: %v", err)
	}
	switch cfg.Mode {
	case "none":
		if cfg.LockMode != "" || cfg.Days != 0 {
			return cfg, fault.New(fault.Invalid, "retention_lock mode 'none' forbids lock_mode and days")
		}
	case "s3_object_lock":
		if kind != TargetS3 {
			return cfg, fault.New(fault.Invalid, "s3_object_lock is only valid for s3 targets")
		}
		if cfg.LockMode != "governance" && cfg.LockMode != "compliance" {
			return cfg, fault.New(fault.Invalid, "s3_object_lock lock_mode must be 'governance' or 'compliance'")
		}
		if cfg.Days < 1 {
			return cfg, fault.New(fault.Invalid, "s3_object_lock days must be >= 1")
		}
	case "provider_managed":
		if kind != TargetS3 {
			return cfg, fault.New(fault.Invalid, "provider_managed retention_lock is only valid for s3 targets")
		}
		if cfg.LockMode != "" || cfg.Days != 0 {
			return cfg, fault.New(fault.Invalid, "provider_managed retention_lock forbids lock_mode and days")
		}
	default:
		return cfg, fault.New(fault.Invalid, "retention_lock mode must be 'none', 's3_object_lock', or 'provider_managed'")
	}
	return cfg, nil
}

// ValidateTarget checks all structural invariants on a Target.
func ValidateTarget(t Target) error {
	if strings.TrimSpace(t.Name) == "" {
		return fault.New(fault.Invalid, "target name is required")
	}
	switch t.Kind {
	case TargetS3:
		if t.NodeID != nil {
			return fault.New(fault.Invalid, "s3 target must not specify node_id")
		}
		if _, err := ParseS3Config(t.ConfigJSON); err != nil {
			return err
		}
	case TargetSFTP:
		if t.NodeID != nil {
			return fault.New(fault.Invalid, "sftp target must not specify node_id")
		}
		if _, err := ParseSFTPConfig(t.ConfigJSON); err != nil {
			return err
		}
	case TargetFilesystem:
		if _, err := ParseFilesystemConfig(t.ConfigJSON); err != nil {
			return err
		}
	default:
		return fault.New(fault.Invalid, "target kind must be 's3', 'sftp', or 'filesystem'")
	}
	if t.TransferMode != TransferDirect && t.TransferMode != TransferHubRelay {
		return fault.New(fault.Invalid, "transfer_mode must be 'direct' or 'hub_relay'")
	}
	if err := validateFilesystemNodeOwnership(t); err != nil {
		return err
	}
	if t.NetworkScope != NetworkPublic && t.NetworkScope != NetworkPrivateAllowed {
		return fault.New(fault.Invalid, "network_scope must be 'public' or 'private_allowed'")
	}
	if t.ConditionalCreate != ConditionalRequired && t.ConditionalCreate != ConditionalUnsupported {
		return fault.New(fault.Invalid, "conditional_create must be 'required' or 'unsupported'")
	}
	if _, err := ParseRetentionLock(t.RetentionLockJSON, t.Kind); err != nil {
		return err
	}
	return nil
}

// ParseRetentionPolicy decodes and validates RetentionPolicy JSON.
func ParseRetentionPolicy(raw string) (RetentionPolicy, error) {
	var p RetentionPolicy
	if err := jsonstrict.Decode([]byte(raw), &p); err != nil {
		return p, fault.New(fault.Invalid, "retention: %v", err)
	}
	if err := p.Validate(); err != nil {
		return p, err
	}
	return p, nil
}

// ParseSourceSpec decodes and validates SourceSpec JSON for kind.
func ParseSourceSpec(kind SourceKind, raw string) (SourceSpec, error) {
	var s SourceSpec
	if err := jsonstrict.Decode([]byte(raw), &s); err != nil {
		return s, fault.New(fault.Invalid, "source_spec: %v", err)
	}
	switch kind {
	case SourceHubControl:
		if s.ServiceName != "" || len(s.Mounts) > 0 || len(s.Paths) > 0 {
			return s, fault.New(fault.Invalid, "hub_control source_spec must be empty")
		}
	case SourceServiceDocker:
		if strings.TrimSpace(s.ServiceName) == "" {
			return s, fault.New(fault.Invalid, "service_docker source_spec requires service_name")
		}
		if len(s.Paths) > 0 {
			return s, fault.New(fault.Invalid, "service_docker source_spec must not specify paths")
		}
	case SourceServiceSystemdDir:
		if strings.TrimSpace(s.ServiceName) == "" {
			return s, fault.New(fault.Invalid, "service_systemd_dir source_spec requires service_name")
		}
		if len(s.Mounts) > 0 || len(s.Paths) > 0 {
			return s, fault.New(fault.Invalid, "service_systemd_dir source_spec must not specify mounts or paths")
		}
	case SourceHostPaths:
		if s.ServiceName != "" || len(s.Mounts) > 0 {
			return s, fault.New(fault.Invalid, "host_paths source_spec must not specify service_name or mounts")
		}
		if len(s.Paths) == 0 {
			return s, fault.New(fault.Invalid, "host_paths source_spec requires non-empty paths")
		}
		for _, p := range s.Paths {
			if p == "" || !strings.HasPrefix(p, "/") || p == "/" || path.Clean(p) != p || strings.Contains(p, "\x00") {
				return s, fault.New(fault.Invalid, "host_paths entry %q must be a clean non-root absolute path", p)
			}
			for _, seg := range strings.Split(p, "/") {
				if seg == ".." {
					return s, fault.New(fault.Invalid, "host_paths entry %q must not contain '..'", p)
				}
			}
		}
	default:
		return s, fault.New(fault.Invalid, "invalid source_kind %q", kind)
	}
	return s, nil
}

// ValidatePolicy checks all structural invariants on a Policy.
func ValidatePolicy(p Policy) error {
	if strings.TrimSpace(p.Name) == "" {
		return fault.New(fault.Invalid, "policy name is required")
	}
	switch p.SourceKind {
	case SourceHubControl:
		if p.NodeID != nil {
			return fault.New(fault.Invalid, "hub_control policy must not specify node_id")
		}
	case SourceServiceDocker, SourceServiceSystemdDir, SourceHostPaths:
		if p.NodeID != nil && strings.TrimSpace(*p.NodeID) == "" {
			return fault.New(fault.Invalid, "backup policy node_id must be omitted for local hub or non-empty for spoke")
		}
	default:
		return fault.New(fault.Invalid, "invalid source_kind %q", p.SourceKind)
	}
	if _, err := ParseSourceSpec(p.SourceKind, p.SourceSpecJSON); err != nil {
		return err
	}
	if strings.TrimSpace(p.TargetID) == "" {
		return fault.New(fault.Invalid, "target_id is required")
	}
	if strings.TrimSpace(p.Timezone) == "" {
		return fault.New(fault.Invalid, "timezone is required")
	}
	if _, err := time.LoadLocation(p.Timezone); err != nil {
		return fault.New(fault.Invalid, "timezone: %v", err)
	}
	if _, err := schedule.Parse(p.ScheduleExpr); err != nil {
		return fault.New(fault.Invalid, "schedule: %v", err)
	}
	if p.VerifyScheduleExpr != nil {
		if _, err := schedule.Parse(*p.VerifyScheduleExpr); err != nil {
			return fault.New(fault.Invalid, "verify_schedule_expr: %v", err)
		}
	}
	if p.MisfirePolicy != MisfireSkip && p.MisfirePolicy != MisfireRunOnce {
		return fault.New(fault.Invalid, "misfire_policy must be 'skip' or 'run_once'")
	}
	if _, err := ParseRetentionPolicy(p.RetentionJSON); err != nil {
		return err
	}
	if p.RestoreDrillDays < 0 {
		return fault.New(fault.Invalid, "restore_drill_days must be >= 0")
	}
	if p.FailureAlertThreshold < 1 {
		return fault.New(fault.Invalid, "failure_alert_threshold must be >= 1")
	}
	return nil
}

// validateFilesystemNodeOwnership enforces spec §10.3:
// - filesystem + direct requires an explicit node_id (Spoke-local mount)
// - filesystem + hub_relay must leave node_id nil (Hub-local directory)
func validateFilesystemNodeOwnership(t Target) error {
	if t.Kind != TargetFilesystem {
		return nil
	}
	hasNode := t.NodeID != nil && strings.TrimSpace(*t.NodeID) != ""
	switch t.TransferMode {
	case TransferDirect:
		if !hasNode {
			return fault.New(fault.Invalid, "filesystem direct target requires node_id (spoke-local mount ownership)")
		}
	case TransferHubRelay:
		if hasNode {
			return fault.New(fault.Invalid, "filesystem hub_relay target must not set node_id (hub-local path only)")
		}
	}
	return nil
}

// ValidatePolicyTargetOwnership enforces spec §10.3 policy-to-target ownership:
// a filesystem direct target belongs to a specific node_id, so only policies
// targeting that same node_id may bind to it.
func ValidatePolicyTargetOwnership(pol Policy, tg Target) error {
	if err := validateFilesystemNodeOwnership(tg); err != nil {
		return err
	}
	if tg.Kind == TargetFilesystem && tg.TransferMode == TransferDirect {
		if pol.NodeID == nil || strings.TrimSpace(*pol.NodeID) == "" {
			return fault.New(fault.Invalid, "policy without node_id cannot use filesystem direct target %q", tg.Name)
		}
		if tg.NodeID == nil || *pol.NodeID != *tg.NodeID {
			return fault.New(fault.Invalid, "policy node_id %q does not match filesystem direct target node_id", *pol.NodeID)
		}
	}
	return nil
}

// ValidateTargetSharing enforces the lateral-movement isolation invariant:
// a hub_control policy must never share a backup_target with any direct-mode
// Spoke policy.
func ValidateTargetSharing(target TransferMode, candidate SourceKind, others []SourceKind) error {
	if target != TransferDirect {
		return nil
	}
	if candidate == SourceHubControl {
		for _, other := range others {
			if other != SourceHubControl {
				return fault.New(fault.Conflict, "hub_control policy cannot share a direct-transfer target with Spoke policies")
			}
		}
		return nil
	}
	for _, other := range others {
		if other == SourceHubControl {
			return fault.New(fault.Conflict, "direct-transfer Spoke policy cannot share a target with a hub_control policy")
		}
	}
	return nil
}

// ObjectKeys builds the canonical object, manifest, and tombstone keys for a snapshot.
func ObjectKeys(prefix, installationID, policyID, snapshotID string, createdAt int64) (objectKey, manifestKey, tombstoneKey string) {
	ts := time.Unix(createdAt, 0).UTC().Format("20060102T150405Z")
	base := path.Join(installationID, policyID)
	if prefix != "" {
		base = path.Join(prefix, base)
	}
	objectKey = path.Join(base, "snapshots", fmt.Sprintf("%s-%s.acbk", ts, snapshotID))
	manifestKey = path.Join(base, "manifests", fmt.Sprintf("%s-%s.manifest.json", ts, snapshotID))
	tombstoneKey = path.Join(base, "tombstones", fmt.Sprintf("%s.json", snapshotID))
	return objectKey, manifestKey, tombstoneKey
}

// TargetPrefix extracts the validated prefix from a target's ConfigJSON.
func TargetPrefix(t Target) (string, error) {
	switch t.Kind {
	case TargetS3:
		c, err := ParseS3Config(t.ConfigJSON)
		return c.Prefix, err
	case TargetSFTP:
		c, err := ParseSFTPConfig(t.ConfigJSON)
		return c.Prefix, err
	case TargetFilesystem:
		c, err := ParseFilesystemConfig(t.ConfigJSON)
		return c.Prefix, err
	default:
		return "", fault.New(fault.Invalid, "unknown target kind %q", t.Kind)
	}
}
