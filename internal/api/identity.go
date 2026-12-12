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
)

// LoginParams is a login attempt.
type LoginParams struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

// Redacted drops the password.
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
