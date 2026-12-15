package port

// Key statuses in the control service's key records.
const (
	KeyActive   = "active"
	KeyDisabled = "disabled"
	KeyRevoked  = "revoked"
)

// KeyAddedByAirctl marks a key added through airctl.
const KeyAddedByAirctl = "airctl"

// SSHKey is the control service's record of a key added through airctl
// (sshkeys); keys in authorized_keys without one are external.
type SSHKey struct {
	User        string
	Fingerprint string
	Name        string
	PublicKey   string
	Status      string
	AddedBy     string
	CreatedAt   int64
	UpdatedAt   int64
}

// SSHKeyRepo stores the keys added through airctl (sshkeys). Owned by
// control/app/sshkey; control/app/account deletes a deleted user's keys.
type SSHKeyRepo interface {
	ListKeys(user string) ([]SSHKey, error)
	// GetKey is fault.NotFound for a key airctl has no record of.
	GetKey(user, fp string) (SSHKey, error)
	PutKey(k SSHKey) error
	// DeleteKeys deletes a user's records (none is no error).
	DeleteKeys(user string) error
}
