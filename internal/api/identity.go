package api

// Identity operations: the own account store's passwords and the
// delegation sessions of the CTL service.
const (
	// OpIdentityLogin checks a password and opens a delegation session
	// (CTL service connections only).
	OpIdentityLogin Op = "identity.login"
	// OpIdentityLogout ends a delegation session (CTL service only).
	OpIdentityLogout Op = "identity.logout"
	// OpIdentityPasswd sets an account's web password (argon2id).
	OpIdentityPasswd Op = "identity.passwd"
	// OpIdentityTOTPBegin starts binding a TOTP second factor to the
	// caller's own account (returns the secret once).
	OpIdentityTOTPBegin Op = "identity.totp.begin"
	// OpIdentityTOTPConfirm finishes binding with a first valid code.
	OpIdentityTOTPConfirm Op = "identity.totp.confirm"
	// OpIdentityTOTPDisable removes the second factor (own account with a
	// valid code, or an administrator for anyone).
	OpIdentityTOTPDisable Op = "identity.totp.disable"
)

// LoginParams is a login attempt.
type LoginParams struct {
	User     string `json:"user"`
	Password string `json:"password"`
	// TOTP is the current code when the account has a second factor.
	TOTP string `json:"totp,omitempty"`
}

// Redacted drops the password and the code.
func (p *LoginParams) Redacted() any { return LoginParams{User: p.User} }

// LoginResult is an opened session: the delegation token the CTL service
// presents on the user's requests, bound to the user and its expiry.
type LoginResult struct {
	User      string `json:"user"`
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
	User     string `json:"user"`
	Password string `json:"password"`
}

// Redacted drops the password.
func (p *PasswdParams) Redacted() any { return PasswdParams{User: p.User} }

// TOTPBeginResult is the secret being bound, shown once: base32 for manual
// entry and the otpauth:// URI for a QR code.
type TOTPBeginResult struct {
	User   string `json:"user"`
	Secret string `json:"secret"`
	URI    string `json:"uri"`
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
	User string `json:"user"`
	Code string `json:"code,omitempty"`
}

// Redacted drops the code.
func (p *TOTPDisableParams) Redacted() any { return TOTPDisableParams{User: p.User} }
