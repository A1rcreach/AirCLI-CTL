package api

// Control-plane Scoped API Token operations (identity module).
const (
	OpIdentityTokenCreate Op = "identity.token.create"
	OpIdentityTokenList   Op = "identity.token.list"
	OpIdentityTokenRevoke Op = "identity.token.revoke"
)

type APITokenCreateParams struct {
	Name      string   `json:"name"`
	Ops       []string `json:"ops,omitempty"`
	Nodes     []string `json:"nodes,omitempty"`
	Services  []string `json:"services,omitempty"`
	ExpiresIn int      `json:"expires_in_seconds,omitempty"`
}

type APITokenCreated struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

type APITokenInfo struct {
	ID         string   `json:"id"`
	Account    string   `json:"account"`
	Name       string   `json:"name"`
	Ops        []string `json:"ops,omitempty"`
	Nodes      []string `json:"nodes,omitempty"`
	Services   []string `json:"services,omitempty"`
	ExpiresAt  int64    `json:"expires_at,omitempty"`
	LastUsedAt int64    `json:"last_used_at,omitempty"`
	RevokedAt  int64    `json:"revoked_at,omitempty"`
	CreatedAt  int64    `json:"created_at"`
}

type APITokenListParams struct {
	Account string `json:"account,omitempty"`
}

type APITokenRevokeParams struct {
	ID string `json:"id"`
}

// Isolated business-plane SSO management operations (sso module, AdminOnly).
const (
	OpSSOAccountCreate    Op = "sso.account.create"
	OpSSOAccountList      Op = "sso.account.list"
	OpSSOAccountDelete    Op = "sso.account.delete"
	OpSSOAccountGroupsSet Op = "sso.account.groups.set"
	OpSSOSessionList      Op = "sso.session.list"
	OpSSOSessionRevoke    Op = "sso.session.revoke"
	OpSSOKeyRotate        Op = "sso.key.rotate"
)

type SSOAccountCreateParams struct {
	Username    string   `json:"username" audit:"keep"`
	DisplayName string   `json:"display_name,omitempty" audit:"keep"`
	Email       string   `json:"email,omitempty" audit:"keep"`
	Password    string   `json:"password" audit:"drop"`
	Groups      []string `json:"groups,omitempty" audit:"drop"`
}

type SSOAccountInfo struct {
	Username    string   `json:"username"`
	DisplayName string   `json:"display_name,omitempty"`
	Email       string   `json:"email,omitempty"`
	Groups      []string `json:"groups"`
	Disabled    bool     `json:"disabled"`
	CreatedAt   int64    `json:"created_at"`
	UpdatedAt   int64    `json:"updated_at"`
}

type SSOAccountGroupsSetParams struct {
	Username string   `json:"username"`
	Groups   []string `json:"groups"`
}

type SSOSessionInfo struct {
	IDHash    string   `json:"id_hash"`
	Username  string   `json:"username"`
	Groups    []string `json:"groups"`
	ExpiresAt int64    `json:"expires_at"`
	CreatedAt int64    `json:"created_at"`
}

type SSOSessionRevokeParams struct {
	IDHash string `json:"id_hash"`
}

type SSOKeyRotateResult struct {
	KeyID string `json:"key_id"`
}
