package port

import "context"

// Creds encrypts secret material for systemd (systemd-creds). Plaintext
// is passed as []byte and only ever written to the tool's stdin; the
// ciphertext comes back on stdout and is stored by the caller.
type Creds interface {
	// Encrypt returns the encrypted credential for plaintext.
	Encrypt(ctx context.Context, plaintext []byte) ([]byte, error)
	// Check proves ciphertext decrypts on this host without returning
	// the value.
	Check(ctx context.Context, ciphertext []byte) error
	// KeyMode is the key the credentials are bound to ("host").
	KeyMode() string
}

// Secret version states.
const (
	SecretActive   = "active"
	SecretRetiring = "retiring"
	SecretRetired  = "retired"
)

// SecretMeta is what is stored about a secret: never its value.
type SecretMeta struct {
	Name      string
	Current   int
	Revision  int64
	Note      string
	CreatedBy string
	CreatedAt int64
	RotatedAt int64
}

// SecretVersion is one encrypted version of a secret.
type SecretVersion struct {
	Name      string
	Version   int
	Path      string
	CipherSHA string // sha256 of the ciphertext (detects loss or tampering)
	State     string
	CreatedAt int64
}

// SecretBinding is a service credential that references a secret.
type SecretBinding struct {
	Secret, Service, Credential string
}

// SecretRepo stores secret metadata. Owned by app/secret. Bindings are
// derived from service contracts by PutService in the same transaction.
type SecretRepo interface {
	GetSecret(name string) (SecretMeta, error)
	ListSecrets() ([]SecretMeta, error)
	// PutSecret inserts (expect=0) or compare-and-swaps on Revision.
	PutSecret(m SecretMeta, expect int64) error
	DeleteSecret(name string, expect int64) error
	PutVersion(v SecretVersion) error
	ListVersions(name string) ([]SecretVersion, error)
	DeleteVersion(name string, v int) error
	Bindings(name string) ([]SecretBinding, error)
}
