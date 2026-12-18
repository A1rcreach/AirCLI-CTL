package port

import "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/sso"

// SSOKey is a rotatable Ed25519 ticket signing keypair in sso_keys.
type SSOKey struct {
	ID         string
	Pub        []byte
	PrivSealed []byte
	CreatedAt  int64
	RetiredAt  int64
}

// SSOVerifyKey is a Hub public ticket verification key synced to a Spoke.
type SSOVerifyKey struct {
	ID        string
	Pub       []byte
	UpdatedAt int64
}

// SSOOIDCKey is a signing key of the SSO OIDC provider (binding (sso_oidc_keys, id, alg)).
type SSOOIDCKey struct {
	ID        string
	Alg       string
	Sealed    []byte
	Public    []byte
	CreatedAt int64
	RetiredAt int64
}

// SSOOIDCClient is a registered OIDC relying party in the isolated SSO domain.
type SSOOIDCClient struct {
	ID           string
	SignAlg      string
	SecretSHA256 string
	RedirectURIs []string
	Note         string
	CreatedBy    string
	CreatedAt    int64
}

// SSOOIDCCode is an issued authorization code (stored by its sha256) for an SSO user.
type SSOOIDCCode struct {
	CodeSHA256  string
	Client      string
	Username    string
	RedirectURI string
	Challenge   string
	Scope       string
	Nonce       string
	ExpiresAt   int64
}

// SSORepo is the persistence port for the isolated business SSO domain.
type SSORepo interface {
	SSOAccountGet(username string) (sso.Account, bool, error)
	SSOAccountPut(a sso.Account) error
	SSOAccountList() ([]sso.Account, error)
	SSOAccountDelete(username string) error

	SSOSessionGet(idHash string) (sso.Session, bool, error)
	SSOSessionPut(s sso.Session) error
	SSOSessionDelete(idHash string) error
	SSOSessionList() ([]sso.Session, error)
	SSOSessionSweep(now int64) (int64, error)

	// Multi-row rotatable Ed25519 ticket keys.
	SSOKeyList() ([]SSOKey, error)
	SSOKeyPut(k SSOKey) error
	SSOKeyRetire(id string, at int64) error

	// Spoke offline verification keys synced from Hub.
	SSOVerifyKeyReplaceAll(keys []SSOVerifyKey) error
	SSOVerifyKeyList() ([]SSOVerifyKey, error)

	// Isolated OIDC IdP for hosted business services.
	ListSSOOIDCKeys() ([]SSOOIDCKey, error)
	PutSSOOIDCKey(k SSOOIDCKey) error
	ListSSOOIDCClients() ([]SSOOIDCClient, error)
	SSOOIDCClient(id string) (SSOOIDCClient, error)
	AddSSOOIDCClient(c SSOOIDCClient) error
	DeleteSSOOIDCClient(id string) error
	AddSSOOIDCCode(c SSOOIDCCode) error
	TakeSSOOIDCCode(codeSHA256 string) (SSOOIDCCode, error)
	PruneSSOOIDC(now, graceSeconds int64) (int64, error)
}
