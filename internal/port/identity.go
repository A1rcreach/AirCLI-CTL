package port

// Session is a delegation session: the sha256 of its token, the user it
// is bound to and its expiry. The token itself is never stored.
type Session struct {
	TokenSHA256 string
	User        string
	CreatedAt   int64
	ExpiresAt   int64
}

// IdentityRepo stores the own account store: web passwords (argon2id
// hashes) and delegation sessions. Owned by app/identity.
type IdentityRepo interface {
	SetPassword(user, hash string, at int64) error
	// Password returns the hash (ErrNotFound if none).
	Password(user string) (string, error)
	DeletePassword(user string) error
	AddSession(s Session) error
	// Session returns a session by token hash (ErrNotFound if none).
	Session(tokenSHA256 string) (Session, error)
	DeleteSession(tokenSHA256 string) error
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
