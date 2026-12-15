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

// IdentityRepo stores the own account store, the roles assigned to each
// account (access_assignments) and the delegation sessions.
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
	// RolesOf lists the roles assigned to an account, sorted.
	RolesOf(user string) ([]string, error)
	// Assignments lists the roles of every account that holds one.
	Assignments() (map[string][]string, error)
	// Assign gives an account a role (Conflict if it holds it already).
	Assign(user, role string) error
	// Unassign takes a role from an account (NotFound if it does not
	// hold it).
	Unassign(user, role string) error
	// RoleHolders lists the accounts a role is assigned to, sorted.
	RoleHolders(role string) ([]string, error)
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
}

// Passwords hashes and checks passwords (argon2id in adapter/argon2id).
type Passwords interface {
	Hash(password string) (string, error)
	Verify(hash, password string) bool
}

// OIDCKey is a signing key of the OIDC provider: its algorithm, its
// private key (PKCS #8) sealed with systemd-creds (never stored in the
// clear), its public key (PKIX), and when it stopped being the current
// key of its algorithm (0 = it is current). How long it keeps verifying
// after that is the identity.oidc.rotation_grace_seconds setting at the time of the
// question, not a stored date.
type OIDCKey struct {
	ID        string
	Alg       string
	Sealed    []byte
	Public    []byte
	CreatedAt int64
	RetiredAt int64
}

// SigningKeys draws new key pairs for the OIDC provider (implemented by
// adapter/signkey over the standard library's secure random source).
type SigningKeys interface {
	// Generate returns a new key pair for alg (RS256 with oidc.RSABits).
	Generate(alg oidc.Alg) (crypto.Signer, error)
}

// OIDCClient is a registered relying party: the sha256 of its secret
// ("" = public client), its redirect URIs, the account its
// client_credentials tokens act as ("" = none) and the algorithm its
// tokens are signed with.
type OIDCClient struct {
	ID           string
	SignAlg      string
	SecretSHA256 string
	RedirectURIs []string
	Account      string
	Note         string
	CreatedBy    string
	CreatedAt    int64
}

// OIDCCode is an issued authorization code (stored by its sha256), bound
// to the client, the account, the redirect URI and the PKCE challenge.
type OIDCCode struct {
	CodeSHA256  string
	Client      string
	Account     string
	RedirectURI string
	Challenge   string
	Scope       string
	Nonce       string
	ExpiresAt   int64
}

// OIDCRepo stores the OIDC provider's keys, clients and codes. Owned by
// app/identity.
type OIDCRepo interface {
	ListOIDCKeys() ([]OIDCKey, error)
	PutOIDCKey(k OIDCKey) error
	ListOIDCClients() ([]OIDCClient, error)
	// OIDCClient returns a client (ErrNotFound if none).
	OIDCClient(id string) (OIDCClient, error)
	// AddOIDCClient inserts a client (Conflict if the id exists).
	AddOIDCClient(c OIDCClient) error
	DeleteOIDCClient(id string) error
	AddOIDCCode(c OIDCCode) error
	// TakeOIDCCode returns and deletes a code (ErrNotFound if none): a
	// code is redeemed at most once.
	TakeOIDCCode(codeSHA256 string) (OIDCCode, error)
	// PruneOIDC deletes the codes expired at now and the keys whose grace
	// (graceSeconds after they were retired) is over.
	PruneOIDC(now, graceSeconds int64) (int64, error)
}
