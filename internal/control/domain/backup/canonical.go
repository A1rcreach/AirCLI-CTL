package backup

import (
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// marshalCanonical encodes a validated domain value as its canonical JSON.
// Every persisted backup JSON column is written only through these helpers so
// that readers (API projections, Spoke grants, the web console) always observe
// the complete normalized shape instead of whatever subset the client sent.
func marshalCanonical(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", fault.New(fault.Internal, "canonical json: %v", err)
	}
	return string(b), nil
}

// CanonicalTargetConfig parses, validates and re-encodes a target config for
// kind. Optional fields such as prefix carry no omitempty tag, so the canonical
// form always contains every declared key (prefix "" and the host_key_pins array).
func CanonicalTargetConfig(kind TargetKind, raw string) (string, error) {
	switch kind {
	case TargetS3:
		cfg, err := ParseS3Config(raw)
		if err != nil {
			return "", err
		}
		return marshalCanonical(cfg)
	case TargetSFTP:
		cfg, err := ParseSFTPConfig(raw)
		if err != nil {
			return "", err
		}
		return marshalCanonical(cfg)
	case TargetFilesystem:
		cfg, err := ParseFilesystemConfig(raw)
		if err != nil {
			return "", err
		}
		return marshalCanonical(cfg)
	default:
		return "", fault.New(fault.Invalid, "unknown target kind %q", kind)
	}
}

// CanonicalRetentionLock parses, validates and re-encodes a retention lock.
// lock_mode and days are omitempty by design: they are only meaningful for
// s3_object_lock, and mode "none"/"provider_managed" forbid them, so omitting
// their zero values is the canonical (lossless) representation.
func CanonicalRetentionLock(raw string, kind TargetKind) (string, error) {
	cfg, err := ParseRetentionLock(raw, kind)
	if err != nil {
		return "", err
	}
	return marshalCanonical(cfg)
}

// CanonicalRetentionPolicy parses, validates and re-encodes a retention policy.
// No field carries omitempty, so every optional zero-valued bucket
// (hourly/daily/weekly/monthly/yearly/max_age_days) is emitted explicitly.
func CanonicalRetentionPolicy(raw string) (string, error) {
	p, err := ParseRetentionPolicy(raw)
	if err != nil {
		return "", err
	}
	return marshalCanonical(p)
}

// CanonicalSourceSpec parses, validates and re-encodes a policy source spec.
// Its fields are omitempty because each is only meaningful for some source
// kinds, and validation forbids them for the kinds that do not use them.
func CanonicalSourceSpec(kind SourceKind, raw string) (string, error) {
	s, err := ParseSourceSpec(kind, raw)
	if err != nil {
		return "", err
	}
	return marshalCanonical(s)
}
