package port

// Session is a delegation session: the sha256 of its token, the user it
// is bound to and its expiry. The token itself is never stored.
type Session struct {
	TokenSHA256 string
	User        string
	CreatedAt   int64
	ExpiresAt   int64
}

// Account is one entry of the own account store, independent of host
// accounts: its role, the host account bound to it (local CLI by kernel
// uid; owner of host resources), whether it is disabled, the argon2id
// password hash ("" = none yet), the TOTP second factor (secret, a pending secret while binding,
// the last accepted time step) and the failed-login state. TOTP secrets
// live only in the root-only database (0600, its directory 0700).
type Account struct {
	User         string
	Role         string
	HostUser     string // "" = not bound
	HostUID      uint32 // meaningful when HostUser != ""
	Disabled     bool
	Note         string
	Hash         string
	TOTPSecret   []byte // nil = no second factor
	TOTPPending  []byte // secret being bound, until its first code is verified
	TOTPLastStep uint64
	Failures     int
	LockedUntil  int64
	CreatedAt    int64
	UpdatedAt    int64
}

// IdentityRepo stores the own account store and the delegation sessions.
// Owned by app/identity.
type IdentityRepo interface {
	// Account returns an account (ErrNotFound if none).
	Account(user string) (Account, error)
	// AccountByHostUID returns the account bound to a host uid
	// (ErrNotFound if none).
	AccountByHostUID(uid uint32) (Account, error)
	ListAccounts() ([]Account, error)
	PutAccount(a Account) error
	DeleteAccount(user string) error
	AddSession(s Session) error
	// Session returns a session by token hash (ErrNotFound if none).
	Session(tokenSHA256 string) (Session, error)
	DeleteSession(tokenSHA256 string) error
	ListSessions() ([]Session, error)
	// DeleteSessionsOf revokes every session of a user.
	DeleteSessionsOf(user string) (int64, error)
	// PruneSessions deletes the sessions expired at now.
	PruneSessions(now int64) (int64, error)
}

// Passwords hashes and checks passwords (argon2id in adapter/argon2id).
type Passwords interface {
	Hash(password string) (string, error)
	Verify(hash, password string) bool
}
