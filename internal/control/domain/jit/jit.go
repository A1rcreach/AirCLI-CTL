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

// Binding kinds. Stored beside the binding id; sweep rules follow the kind,
// never a string prefix inside the id.
const (
	BindingLogin     = "login"
	BindingOperator  = "operator"
	BindingTransport = "transport"
	BindingToken     = "token"
)

// Binding is what a grant is attached to.
//
//   - login: a persisted login session (web / remote CLI). Ends with that session.
//   - operator: a local-CLI account. Short RPC connections are not a session;
//     the grant lives until TTL, explicit revoke, account disable/delete, or
//     until the control process that issued it is gone (Epoch != current boot).
//   - transport: an ephemeral connection (web channel, remote without login).
//   - token: a scoped API token used over HTTP, which has no login session.
//     Alive while that token is unrevoked and unexpired and its account is enabled.
type Binding struct {
	Kind  string
	ID    string
	Epoch string
}

func (b Binding) Valid() bool {
	switch b.Kind {
	case BindingLogin, BindingOperator, BindingTransport, BindingToken:
		return b.ID != ""
	}
	return false
}

// Scope is the typed lease payload for a JIT privilege escalation grant.
type Scope struct {
	NodeID       string
	HostUser     string
	Reason       string
	TTLSeconds   int
	GrantedAt    int64
	SessionID    string
	BindingKind  string
	BindingEpoch string
}

// Grant represents one time-bounded temporary sudo/privilege escalation grant.
// BindingKind + SessionID identify the binding. BindingEpoch is the issuing
// process boot id for operator bindings and empty otherwise.
type Grant struct {
	ID           string `json:"id"`
	NodeID       string `json:"node_id"`
	Account      string `json:"account"`
	HostUser     string `json:"host_user"`
	Reason       string `json:"reason"`
	State        string `json:"state"`
	TTLSeconds   int    `json:"ttl_seconds"`
	GrantedAt    int64  `json:"granted_at"`
	ExpiresAt    int64  `json:"expires_at"`
	RevokedAt    int64  `json:"revoked_at,omitempty"`
	SessionID    string `json:"session_id"`
	BindingKind  string `json:"binding_kind"`
	BindingEpoch string `json:"binding_epoch,omitempty"`
}

func (g Grant) Binding() Binding {
	return Binding{Kind: g.BindingKind, ID: g.SessionID, Epoch: g.BindingEpoch}
}

// ToLease projects Grant into the generic Lease[Scope] state machine.
func (g Grant) ToLease() lease.Lease[Scope] {
	return lease.Lease[Scope]{
		LeaseID:       g.ID,
		OwnerIdentity: g.Account,
		ExpiresAt:     time.Unix(g.ExpiresAt, 0),
		State:         lease.State(g.State),
		Scope: Scope{
			NodeID:       g.NodeID,
			HostUser:     g.HostUser,
			Reason:       g.Reason,
			TTLSeconds:   g.TTLSeconds,
			GrantedAt:    g.GrantedAt,
			SessionID:    g.SessionID,
			BindingKind:  g.BindingKind,
			BindingEpoch: g.BindingEpoch,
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
// Session-orphan reclaim is decided by the module against binding liveness.
func (g Grant) NeedsReconcile(now int64) bool {
	return g.State == StatePending || g.State == StateRevoking || g.IsExpired(now)
}
