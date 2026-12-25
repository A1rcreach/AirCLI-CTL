package port

import (
	"crypto"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
)

// Session is a delegation session: the sha256 of its token, the user it
// is bound to and its expiry. The token itself is never stored.
type Session struct {
	TokenSHA256 string
	ID          string // the public name of the session (never the token)
	User        string
	Via         string // the entry that opened it (web, remote-cli)
	CreatedAt   int64
	LastSeenAt  int64
	ExpiresAt   int64
}

// Account is one entry of the own account store, independent of host
// accounts: the host account bound to it (local CLI by kernel
// uid; owner of host resources), whether it is disabled, the argon2id
// password hash ("" = none yet), the TOTP second factor (secret, a pending secret while binding,
// the last accepted time step) and the failed-login state. TOTP secrets
// are stored sealed under the CTL master key, never in the clear.
type Account struct {
	User         string
	HostUser     string // "" = not bound
	HostUID      uint32 // meaningful when HostUser != ""
	Disabled     bool
	Note         string
	Hash         string
	TOTPSecret   []byte // sealed (port.Sealer, (identity_accounts, account, totp)); nil = no second factor
	TOTPPending  []byte // sealed like TOTPSecret: the secret being bound, until its first code is verified
	TOTPLastStep uint64
	Failures     int
	LockedUntil  int64
	CreatedAt    int64
	UpdatedAt    int64
}

// IdentityRepo stores accounts, identity groups, account attributes,
// delegation sessions, and API tokens. It does NOT own access_grants
// (owned exclusively by PolicyRepo).
type IdentityRepo interface {
	// Account returns an account (ErrNotFound if none).
	Account(user string) (Account, bool, error)
	// AccountByHostUID returns the account bound to a host uid
	// (ErrNotFound if none).
	AccountByHostUID(uid uint32) (Account, error)
	ListAccounts() ([]Account, error)
	PutAccount(a Account) error
	DeleteAccount(user string) error
	// GroupsOf lists the identity groups an account belongs to, sorted.
	GroupsOf(account string) ([]string, error)
	// AllGroupMembers returns every group's member list, sorted.
	AllGroupMembers() (map[string][]string, error)
	// AttrsOf returns the identity attributes of an account.
	AttrsOf(account string) (map[string]string, error)
	ListGroups() ([]Group, error)
	PutGroup(g Group) error
	DeleteGroup(name string) error
	AddGroupMember(group, account string) error
	RemoveGroupMember(group, account string) error
	SetAccountAttr(account, key, value string) error
	ListAccountAttrs(account string) ([]AccountAttr, error)
	AddSession(s Session) error
	// Session returns a session by token hash (ErrNotFound if none).
	Session(tokenSHA256 string) (Session, error)
	// SessionByID returns a session by its id (ErrNotFound if none).
	SessionByID(id string) (Session, error)
	DeleteSession(tokenSHA256 string) error
	// RevokeSession deletes the session of an id (ErrNotFound if none).
	RevokeSession(id string) error
	// TouchSession records a request of the session at.
	TouchSession(tokenSHA256 string, at int64) error
	// ListSessions lists the sessions of a user, newest first.
	ListSessions(user string) ([]Session, error)
	// DeleteSessionsOf revokes every session of a user.
	DeleteSessionsOf(user string) (int64, error)
	// PruneSessions deletes the sessions expired at now.
	PruneSessions(now int64) (int64, error)

	// Scoped API tokens (actl_...).
	AddAPIToken(t APIToken) error
	ListAPITokens(account string) ([]APIToken, error)
	APITokenByHash(tokenSHA256 string) (APIToken, error)
	APITokenByID(id string) (APIToken, error)
	TouchAPIToken(id string, at int64) error
	RevokeAPIToken(id string, at int64) error
}

// Group is one identity group: a name accounts can belong to.
type Group struct {
	Name      string
	Note      string
	CreatedAt int64
}

// AccountAttr is one identity attribute of an account.
type AccountAttr struct {
	Key   string
	Value string
}

// APIToken is a scoped bearer credential belonging to a control-plane account.
type APIToken struct {
	ID          string
	TokenSHA256 string
	Account     string
	Name        string
	Ops         []string
	Nodes       []string
	Services    []string
	ExpiresAt   int64
	LastUsedAt  int64
	RevokedAt   int64
	CreatedAt   int64
}

// Passwords hashes and checks passwords (argon2id in adapter/argon2id).
type Passwords interface {
	Hash(password string) (string, error)
	Verify(hash, password string) bool
}

// SigningKeys draws new key pairs for the SSO OIDC provider (implemented by
// adapter/signkey over the standard library's secure random source).
type SigningKeys interface {
	// Generate returns a new key pair for alg (RS256 with oidc.RSABits).
	Generate(alg oidc.Alg) (crypto.Signer, error)
}
