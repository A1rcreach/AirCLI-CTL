// Package jit implements time-bounded Just-In-Time privilege escalation
// grants for host terminal sessions, with mandatory TTL bounds and automatic
// revocation on expiry.
package jit

import (
	"fmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Grant lifecycle states.
const (
	StateActive  = "active"
	StateRevoked = "revoked"
	StateExpired = "expired"
)

// TTL bounds (seconds).
const (
	MinTTLSeconds     = 60
	DefaultTTLSeconds = 900
	MaxTTLSeconds     = 3600
)

// Grant represents one time-bounded temporary sudo/privilege escalation grant.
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
