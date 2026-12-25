// Package jit implements time-bounded Just-In-Time privilege escalation
// grants for host terminal sessions, with mandatory TTL bounds and automatic
// revocation on expiry or when the binding session disappears.
package jit

import (
	"fmt"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/lease"
)

// Grant lifecycle states (unified with internal/primitive/lease).
const (
	StatePending  = string(lease.StatePending)
	StateActive   = string(lease.StateActive)
	StateRevoking = string(lease.StateRevoking)
	StateRevoked  = string(lease.StateRevoked)
	StateExpired  = string(lease.StateExpired)
)

// TTL bounds (seconds).
const (
	MinTTLSeconds     = 60
	DefaultTTLSeconds = 900
	MaxTTLSeconds     = 3600
)

// Scope is the typed lease payload for a JIT privilege escalation grant.
type Scope struct {
	NodeID     string
	HostUser   string
	Reason     string
	TTLSeconds int
	GrantedAt  int64
	SessionID  string
}

// Grant represents one time-bounded temporary sudo/privilege escalation grant.
// SessionID is the initiating session the grant is bound to: a transport
// connection session (CLI local/remote) or a persisted login session (web).
// When that session ends — or is gone after a process restart — the grant
// must enter revoking and be reclaimed.
type Grant struct {
	ID         string `json:"id"`
	NodeID     string `json:"node_id"`
	Account    string `json:"account"`
	HostUser   string `json:"host_user"`
	Reason     string `json:"reason"`
	State      string `json:"state"`
	TTLSeconds int    `json:"ttl_seconds"`
	GrantedAt  int64  `json:"granted_at"`
	ExpiresAt  int64  `json:"expires_at"`
	RevokedAt  int64  `json:"revoked_at,omitempty"`
	SessionID  string `json:"session_id"`
}

// ToLease projects Grant into the generic Lease[Scope] state machine.
func (g Grant) ToLease() lease.Lease[Scope] {
	return lease.Lease[Scope]{
		LeaseID:       g.ID,
		OwnerIdentity: g.Account,
		ExpiresAt:     time.Unix(g.ExpiresAt, 0),
		State:         lease.State(g.State),
		Scope: Scope{
			NodeID:     g.NodeID,
			HostUser:   g.HostUser,
			Reason:     g.Reason,
			TTLSeconds: g.TTLSeconds,
			GrantedAt:  g.GrantedAt,
			SessionID:  g.SessionID,
		},
	}
}

// ValidateTTL clamps/validates a requested TTL in seconds.
func ValidateTTL(ttl int) (int, error) {
	if ttl == 0 {
		return DefaultTTLSeconds, nil
	}
	if ttl < MinTTLSeconds || ttl > MaxTTLSeconds {
		return 0, fault.User(fault.Invalid, "err.detail.access.jit_ttl_between_seconds", map[string]string{"between": fmt.Sprint(MinTTLSeconds), "value": fmt.Sprint(MaxTTLSeconds)}, "jit ttl must be between %d and %d seconds", MinTTLSeconds, MaxTTLSeconds)
	}
	return ttl, nil
}

// IsExpired reports whether an active grant has passed its deadline at now.
func (g Grant) IsExpired(now int64) bool {
	return g.State == StateActive && now >= g.ExpiresAt
}

// IsTerminal reports whether the grant is in a terminal state.
func (g Grant) IsTerminal() bool {
	return g.State == StateRevoked || g.State == StateExpired
}

// NeedsReconcile reports whether the grant requires background reconciliation:
// an expired active grant, a grant stuck in revoking, or an orphaned pending grant.
// Session-orphan reclaim is decided by the module against SessionAlive.
func (g Grant) NeedsReconcile(now int64) bool {
	return g.State == StatePending || g.State == StateRevoking || g.IsExpired(now)
}
