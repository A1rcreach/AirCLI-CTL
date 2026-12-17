package port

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

// SecretVersion is one version of a secret (its encrypted file lies at
// secretref.VersionPath under the host agent's service secrets directory).
type SecretVersion struct {
	Name      string
	Version   int
	State     string
	CreatedAt int64
}

// SecretBinding is a service credential that references a secret, and
// the version the service's installed artifact delivers (0: none).
type SecretBinding struct {
	Secret, Service, Credential string
	Delivered                   int
}

// SecretRepo stores secret metadata (secrets, secret_versions). Owned by
// control/app/secret. Bindings are written by PutService (control/app/
// service) in the same transaction as the service record.
type SecretRepo interface {
	// GetSecret is fault.NotFound for an unknown secret.
	GetSecret(name string) (SecretMeta, error)
	ListSecrets() ([]SecretMeta, error)
	// PutSecret inserts (expect=0) or compare-and-swaps on Revision.
	PutSecret(m SecretMeta, expect int64) error
	DeleteSecret(name string, expect int64) error
	PutVersion(v SecretVersion) error
	ListVersions(name string) ([]SecretVersion, error)
	Bindings(name string) ([]SecretBinding, error)
	// PutRedelivery queues the re-delivery of a rotated secret to one
	// service (a queued one gets the newer version); DeleteRedelivery drops
	// it once delivered, only while it still names r's version.
	PutRedelivery(r Redelivery) error
	DeleteRedelivery(r Redelivery) error
	ListRedeliveries() ([]Redelivery, error)
}

// Redelivery is a re-delivery a rotation queued and not yet done: written
// in the rotation's transaction, deleted in the transaction recording the
// service on the current version, so a crash in between is resumed at
// start and at every Settle.
type Redelivery struct {
	Secret  string
	Service string
	// Version is the secret's version to deliver: a later rotation before
	// the delivery raises it, and the entry goes only with that version.
	Version   int
	CreatedAt int64
}
