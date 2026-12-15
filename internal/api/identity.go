package api

// Identity operations: the own account store's passwords and the
// delegation sessions of the control service.
const (
	// OpIdentityLogin checks a password and opens a delegation session
	// (control service connections only).
	OpIdentityLogin Op = "identity.login"
	// OpIdentityLogout ends a delegation session (control service only).
	OpIdentityLogout Op = "identity.logout"
	// OpIdentitySessionList lists an account's login sessions (its own;
	// an administrator anyone's); OpIdentitySessionRevoke ends one;
	// OpIdentitySessionRevokeAll (an administrator's) ends every session
	// of one account.
	OpIdentitySessionList      Op = "identity.session.list"
	OpIdentitySessionRevoke    Op = "identity.session.revoke"
	OpIdentitySessionRevokeAll Op = "identity.session.revoke_all"
	// OpIdentityPasswd sets an account's password (argon2id).
	OpIdentityPasswd Op = "identity.passwd"
	// OpIdentityTOTPBegin starts binding a TOTP second factor to the
	// caller's own account (returns the secret once).
	OpIdentityTOTPBegin Op = "identity.totp.begin"
	// OpIdentityTOTPConfirm finishes binding with a first valid code.
	OpIdentityTOTPConfirm Op = "identity.totp.confirm"
	// OpIdentityTOTPDisable removes the second factor (own account with a
	// valid code, or an administrator for anyone).
	OpIdentityTOTPDisable Op = "identity.totp.disable"
	// Account store (admin): accounts are independent of host accounts.
	OpIdentityAccountList    Op = "identity.account.list"
	OpIdentityAccountCreate  Op = "identity.account.create"
	OpIdentityAccountDelete  Op = "identity.account.delete"
	OpIdentityAccountDisable Op = "identity.account.disable"
	OpIdentityAccountEnable  Op = "identity.account.enable"
	// OpIdentityAccountRoleAdd and OpIdentityAccountRoleRemove assign a
	// role to an account and take it away (an account's roles combine as
	// a union).
	OpIdentityAccountRoleAdd    Op = "identity.account.role.add"
	OpIdentityAccountRoleRemove Op = "identity.account.role.remove"
	// OpIdentityAccountBind binds a host account (its uid identifies the
	// account on the local CLI; it owns host resources).
	OpIdentityAccountBind   Op = "identity.account.bind"
	OpIdentityAccountUnbind Op = "identity.account.unbind"
)

// AccountCreateParams creates an account (no password yet).
type AccountCreateParams struct {
	Name  string   `json:"name"`
	Roles []string `json:"roles,omitempty"` // none = only its own resources
	Host  string   `json:"host,omitempty"`  // host account to bind
	Note  string   `json:"note,omitempty"`
}

// AccountRoleParams names an account and one role (role add/remove).
type AccountRoleParams struct {
	Name   string `json:"name"`
	Role   string `json:"role"`
	DryRun bool   `json:"dry_run,omitempty"`
}

// AccountBindParams binds a host account to an account.
type AccountBindParams struct {
	Name string `json:"name"`
	Host string `json:"host"`
}

// AccountInfo is an account as listed (never the password or TOTP secret).
type AccountInfo struct {
	Name        string   `json:"name"`
	Roles       []string `json:"roles"`
	Host        string   `json:"host,omitempty"`
	HostUID     uint32   `json:"host_uid,omitempty"`
	Disabled    bool     `json:"disabled"`
	Password    bool     `json:"password"`
	TOTP        bool     `json:"totp"`
	LockedUntil int64    `json:"locked_until,omitempty"`
	Note        string   `json:"note,omitempty"`
	CreatedAt   int64    `json:"created_at"`
}

// LoginParams is a login attempt.
type LoginParams struct {
	Account  string `json:"account"`
	Password string `json:"password"`
	// TOTP is the current code when the account has a second factor.
	TOTP string `json:"totp,omitempty"`
}

// Redacted drops the password and the code.
func (p *LoginParams) Redacted() any { return LoginParams{Account: p.Account} }

// LoginResult is an opened session: the delegation token the control service
// presents on the user's requests, bound to the user and its expiry.
type LoginResult struct {
	Account   string `json:"account"`
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
}

// LogoutParams names the session to end.
type LogoutParams struct {
	Token string `json:"token"`
}

// Redacted drops the token.
func (p *LogoutParams) Redacted() any { return LogoutParams{} }

// PasswdParams sets a password.
type PasswdParams struct {
	Account  string `json:"account"`
	Password string `json:"password"`
}

// Redacted drops the password.
func (p *PasswdParams) Redacted() any { return PasswdParams{Account: p.Account} }

// TOTPBeginResult is the secret being bound, shown once: base32 for manual
// entry and the otpauth:// URI for a QR code.
type TOTPBeginResult struct {
	Account string `json:"account"`
	Secret  string `json:"secret"`
	URI     string `json:"uri"`
}

// TOTPCodeParams carries a code (confirm).
type TOTPCodeParams struct {
	Code string `json:"code"`
}

// Redacted drops the code.
func (p *TOTPCodeParams) Redacted() any { return TOTPCodeParams{} }

// TOTPDisableParams removes a second factor; Code is required on one's
// own account unless the caller is an administrator.
type TOTPDisableParams struct {
	Account string `json:"account"`
	Code    string `json:"code,omitempty"`
}

// Redacted drops the code.
func (p *TOTPDisableParams) Redacted() any { return TOTPDisableParams{Account: p.Account} }

// SessionListParams names the account whose sessions to list (empty: the
// caller's).
type SessionListParams struct {
	Account string `json:"account"`
}

// SessionRevokeParams names a session by its id.
type SessionRevokeParams struct {
	ID string `json:"id"`
}

// SessionRevokeAllParams names the account whose sessions all end.
type SessionRevokeAllParams struct {
	Account string `json:"account"`
}

// SessionInfo is one login session; the token never leaves the control
// service (only its sha256 is stored).
type SessionInfo struct {
	ID         string `json:"id"`
	Account    string `json:"account"`
	Via        string `json:"via"`
	CreatedAt  int64  `json:"created_at"`
	LastSeenAt int64  `json:"last_seen_at"`
	ExpiresAt  int64  `json:"expires_at"`
	// Current marks the session the request came with.
	Current bool `json:"current"`
}

// SessionListResult lists the sessions not yet expired, newest first.
type SessionListResult struct {
	Sessions []SessionInfo `json:"sessions"`
}
