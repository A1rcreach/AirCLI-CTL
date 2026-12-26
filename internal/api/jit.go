package api

// Time-bounded Just-In-Time (JIT) privilege escalation operations.
const (
	OpJITGrantRequest Op = "jit.grant.request"
	OpJITGrantRevoke  Op = "jit.grant.revoke"
	OpJITGrantList    Op = "jit.grant.list"
)

type JITGrantRequestParams struct {
	NodeID     string `json:"node_id"`
	HostUser   string `json:"host_user"`
	Reason     string `json:"reason,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

type JITGrantRevokeParams struct {
	ID string `json:"id"`
}

type JITGrantListParams struct {
	NodeID string `json:"node_id"`
}

type JITGrantInfo struct {
	ID          string `json:"id"`
	NodeID      string `json:"node_id"`
	Account     string `json:"account"`
	HostUser    string `json:"host_user"`
	Reason      string `json:"reason,omitempty"`
	State       string `json:"state"`
	TTLSeconds  int    `json:"ttl_seconds"`
	GrantedAt   int64  `json:"granted_at"`
	ExpiresAt   int64  `json:"expires_at"`
	RevokedAt   int64  `json:"revoked_at,omitempty"`
	SessionID   string `json:"session_id,omitempty"`
	BindingKind string `json:"binding_kind,omitempty"`
}
