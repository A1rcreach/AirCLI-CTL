package backup

import "strings"

// TargetLocality classifies where a backup target physically resides relative
// to the Hub control plane.
type TargetLocality string

const (
	// LocalityRemoteShared is a network-accessible store (S3, SFTP) reachable
	// from the Hub.
	LocalityRemoteShared TargetLocality = "remote_shared"
	// LocalityHubLocal is a filesystem target owned by the Hub itself (either
	// hub_relay staging onto Hub disk or a direct filesystem target bound to
	// the Hub's own node).
	LocalityHubLocal TargetLocality = "hub_local"
	// LocalitySpokeLocal is a filesystem target residing on a remote Spoke's
	// local disk. The Hub MUST NEVER open, probe, GC, verify, or delete it.
	LocalitySpokeLocal TargetLocality = "spoke_local"
)

const localNodeAlias = "local"

func isHubLocalNodeID(nodeID, hubNodeID string) bool {
	id := strings.TrimSpace(nodeID)
	if id == "" || id == localNodeAlias {
		return true
	}
	return hubNodeID != "" && id == hubNodeID
}

// IsHubLocalPolicy reports whether p backs up the Hub itself (hub_control or a
// host/service policy targeting the Hub's local node).
func IsHubLocalPolicy(p Policy, hubNodeID string) bool {
	if p.SourceKind == SourceHubControl {
		return true
	}
	if p.NodeID == nil {
		return true
	}
	return isHubLocalNodeID(*p.NodeID, hubNodeID)
}

// ResolveTargetLocality determines the physical locality of tg relative to the
// Hub. For filesystem+direct targets, it fails closed to LocalitySpokeLocal
// whenever ownership cannot be proven Hub-local.
func ResolveTargetLocality(tg Target, pol *Policy, hubNodeID string) TargetLocality {
	if tg.Kind != TargetFilesystem {
		return LocalityRemoteShared
	}
	if tg.TransferMode == TransferHubRelay {
		return LocalityHubLocal
	}
	// TargetFilesystem with TransferDirect (or any non-hub_relay mode):
	// 1. If tg declares a node_id, a non-Hub node_id immediately marks it Spoke-local.
	if tg.NodeID != nil && strings.TrimSpace(*tg.NodeID) != "" {
		if !isHubLocalNodeID(*tg.NodeID, hubNodeID) {
			return LocalitySpokeLocal
		}
		if pol != nil && !IsHubLocalPolicy(*pol, hubNodeID) {
			return LocalitySpokeLocal
		}
		return LocalityHubLocal
	}
	// 2. Without tg.NodeID, require an explicit Hub-local policy; otherwise fail closed.
	if pol != nil && IsHubLocalPolicy(*pol, hubNodeID) {
		return LocalityHubLocal
	}
	return LocalitySpokeLocal
}
