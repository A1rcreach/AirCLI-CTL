// Package node is the multi-node domain: hub directory, join tokens,
// signed desired envelopes, sync jobs and cross-node restore jobs.
// Pure: no I/O. Inventory authority stays on each node; the hub only
// aggregates directory rows and job orchestration state.
package node

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// StreamKind identifies a logical stream multiplexed over a node mTLS tunnel.
type StreamKind byte

const (
	StreamControl   StreamKind = 0x01
	StreamTelemetry StreamKind = 0x02
	StreamOpRPC     StreamKind = 0x03
	StreamSession   StreamKind = 0x04
	StreamBlob      StreamKind = 0x05
	StreamDescribe  StreamKind = 0x06
	StreamDropPlan  StreamKind = 0x07
)

// String returns a human-readable label for k.
func (k StreamKind) String() string {
	switch k {
	case StreamControl:
		return "control"
	case StreamTelemetry:
		return "telemetry"
	case StreamOpRPC:
		return "op_rpc"
	case StreamSession:
		return "session"
	case StreamBlob:
		return "blob"
	case StreamDescribe:
		return "describe"
	case StreamDropPlan:
		return "drop_plan"
	default:
		return fmt.Sprintf("unknown(0x%02x)", byte(k))
	}
}

// Status is a node's directory status at the hub.
type Status string

const (
	StatusJoining Status = "joining"
	StatusOnline  Status = "online"
	StatusOffline Status = "offline"
	StatusRevoked Status = "revoked"
)

// ValidStatus reports whether s is a known status.
func ValidStatus(s Status) bool {
	switch s {
	case StatusJoining, StatusOnline, StatusOffline, StatusRevoked:
		return true
	}
	return false
}

// TokenKind is how a join token may be consumed.
type TokenKind string

const (
	TokenOnce     TokenKind = "once"
	TokenReusable TokenKind = "reusable"
)

// ConflictPolicy decides what a sync commit does when the target already
// holds a newer or divergent version of an object.
type ConflictPolicy string

const (
	ConflictReject     ConflictPolicy = "reject"
	ConflictSourceWins ConflictPolicy = "source_wins"
)

// JobPhase is the shared state machine for sync and restore jobs.
type JobPhase string

const (
	PhasePending    JobPhase = "pending"
	PhasePreparing  JobPhase = "preparing"
	PhasePrepared   JobPhase = "prepared"
	PhaseCommitting JobPhase = "committing"
	PhaseSucceeded  JobPhase = "succeeded"
	PhaseFailed     JobPhase = "failed"
	PhaseCancelled  JobPhase = "cancelled"
)

// HubMode is whether this control service acts as a hub.
type HubMode string

const (
	HubOff HubMode = "off"
	HubOn  HubMode = "on"
)

// LocalNodeID is the canonical identifier for the local control-plane host
// when running standalone (HubOff), and an alias for the local Hub directory
// node when Hub is enabled (HubOn).
const LocalNodeID = "local"

// Node is one managed machine in the hub directory. The inventory summary
// is a cache (AsOf); the node remains authoritative for its own records.
type Node struct {
	ID            string
	Name          string
	Labels        map[string]string
	Status        Status
	CertFP        string
	PrevCertFP    string
	PublicKey     string
	JoinedAt      int64
	LastSeen      int64
	OfflineAfter  int64
	AppliedGen    int64
	PendingGen    int64
	InventoryJSON string
	InventoryAsOf int64
	// HostCapabilitiesJSON is the hub cache of observed host capabilities
	// (runtime engines and later host-level agents). HostCapabilitiesAsOf
	// is the observation time; the node remains authoritative via live probe.
	HostCapabilitiesJSON string
	HostCapabilitiesAsOf int64
}

// JoinToken is a hub-issued enrollment secret (hashed at rest).
type JoinToken struct {
	ID        string
	Kind      TokenKind
	Label     string
	Hash      string
	ExpiresAt int64
	UsesLeft  int
	CreatedBy string
	CreatedAt int64
	RevokedAt int64
}

// DesiredEnvelope is the signed expectation the hub issues for one node.
type DesiredEnvelope struct {
	NodeID      string
	Generation  int64
	IssuedAt    int64
	ExpiresAt   int64
	IntentsJSON string
	Signature   string
}

// SyncObjectRef names one portable object in a sync job.
type SyncObjectRef struct {
	Kind string
	Name string
}

// SyncJob moves selected portable objects from a source to targets.
type SyncJob struct {
	ID            string
	SourceNodeID  string
	Targets       []string
	Objects       []SyncObjectRef
	Conflict      ConflictPolicy
	Phase         JobPhase
	Error         string
	CreatedBy     string
	CreatedAt     int64
	UpdatedAt     int64
	PayloadSHA256 string
	PayloadJSON   string
	TargetResults []TargetResult
}

// RestoreRemap tells the target how to adapt source-local facts.
type RestoreRemap struct {
	RunAsUser  string `json:"run_as_user"`
	RunAsGroup string `json:"run_as_group"`
	PathFrom   string `json:"path_from"`
	PathTo     string `json:"path_to"`
	PortFrom   int    `json:"port_from"`
	PortTo     int    `json:"port_to"`
}

// RestoreJob moves one service archive from a source node to a target node.
type RestoreJob struct {
	ID            string
	SourceNodeID  string
	TargetNodeID  string
	ServiceName   string
	Archive       string
	ContentSHA256 string
	Remaps        []RestoreRemap
	Phase         JobPhase
	Error         string
	CreatedBy     string
	CreatedAt     int64
	UpdatedAt     int64
	PayloadJSON   string // staged archive bytes (base64) while in flight; cleared after apply
	TargetResults []TargetResult
}

// HubState is the local control service's hub switch and trust material refs.
type HubState struct {
	Mode         HubMode
	NodeID       string
	HubEndpoint  string
	CACertPEM    string
	HeartbeatSec int
	OfflineSec   int
	UpdatedAt    int64
	// Spoke enrollment (this machine as a node). Key material is PEM in memory,
	// sealed at rest in ctl.db via NodeKeySealed.
	NodeCertPEM   string
	NodeKeyPEM    string
	NodeKeySealed []byte
	// Hub listener material (server auth), issued from the platform CA.
	HubServerCertPEM   string
	HubServerKeyPEM    string
	HubServerKeySealed []byte
	Listen             string // configured listen address mirrored into HubEndpoint when set
	AppliedGen         int64
	// Local host metadata persisted across standalone, spoke, and hub modes.
	LocalName     string
	LocalLabels   map[string]string
	LocalJoinedAt int64
}

const (
	DefaultHeartbeatSec = 30
	DefaultOfflineSec   = 90
	MaxLabels           = 32
	MaxLabelKeyLen      = 63
	MaxLabelValLen      = 253
	MaxNameLen          = 64
)

// HashToken returns the at-rest hash of a join token secret.
func HashToken(secret string) string {
	return sha256hex.Sum([]byte(secret))
}

// ValidateName checks a node display name.
func ValidateName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > MaxNameLen {
		return fault.User(fault.Invalid, "err.detail.node.name_length", map[string]string{"max": fmt.Sprint(MaxNameLen)}, "node name length")
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return fault.User(fault.Invalid, "err.detail.node.name_charset", nil, "node name charset")
	}
	return nil
}

// ValidateLabels checks label map bounds.
func ValidateLabels(labels map[string]string) error {
	if len(labels) > MaxLabels {
		return fault.User(fault.Invalid, "err.detail.node.too_many_labels", map[string]string{"max": fmt.Sprint(MaxLabels)}, "too many labels")
	}
	for k, v := range labels {
		if k == "" || len(k) > MaxLabelKeyLen || len(v) > MaxLabelValLen {
			return fault.User(fault.Invalid, "err.detail.node.label_bounds", nil, "label bounds")
		}
	}
	return nil
}

// TokenUsable reports whether t may still enroll a node at now.
func TokenUsable(t JoinToken, now int64) error {
	if t.RevokedAt > 0 {
		return fault.User(fault.Denied, "err.detail.node.token_revoked", nil, "token revoked")
	}
	if t.ExpiresAt > 0 && now >= t.ExpiresAt {
		return fault.User(fault.Denied, "err.detail.node.token_expired", nil, "token expired")
	}
	if t.UsesLeft == 0 {
		return fault.User(fault.Denied, "err.detail.node.token_exhausted", nil, "token exhausted")
	}
	return nil
}

// NextGeneration accepts only a strict increase over applied.
func NextGeneration(applied, incoming int64) error {
	if incoming <= 0 {
		return fault.User(fault.Invalid, "err.detail.node.generation_must_be_positive", nil, "generation must be positive")
	}
	if incoming <= applied {
		return fault.User(fault.Conflict, "err.detail.node.stale_generation", nil, "stale generation")
	}
	return nil
}

// EnvelopeFresh reports whether the envelope is within its lifetime.
func EnvelopeFresh(e DesiredEnvelope, now int64) error {
	if e.ExpiresAt > 0 && now >= e.ExpiresAt {
		return fault.User(fault.Invalid, "err.detail.node.envelope_expired", nil, "envelope expired")
	}
	if e.IssuedAt > 0 && e.IssuedAt > now+60 {
		return fault.User(fault.Invalid, "err.detail.node.envelope_from_the_future", nil, "envelope from the future")
	}
	return nil
}

// MarkOffline demotes online nodes whose OfflineAfter has passed.
func MarkOffline(n *Node, now int64) {
	if n == nil {
		return
	}
	if n.Status == StatusOnline && n.OfflineAfter > 0 && now >= n.OfflineAfter {
		n.Status = StatusOffline
	}
}

// PortableKinds are the object kinds sync may carry.
var PortableKinds = []string{"role_template", "setting_policy", "gateway_site_def"}

// ValidPortable reports whether kind is allowed in a sync job.
func ValidPortable(kind string) bool {
	return slices.Contains(PortableKinds, kind)
}

// HeartbeatAdvance updates last-seen clocks for an online node.
func HeartbeatAdvance(n *Node, now int64, offlineSec int) {
	if offlineSec <= 0 {
		offlineSec = DefaultOfflineSec
	}
	n.LastSeen = now
	n.OfflineAfter = now + int64(offlineSec)
	if n.Status == StatusJoining || n.Status == StatusOffline {
		n.Status = StatusOnline
	}
}

// DurationSeconds converts a positive duration to seconds for storage.
func DurationSeconds(d time.Duration) int {
	sec := int(d / time.Second)
	if sec < 1 {
		return 1
	}
	return sec
}
