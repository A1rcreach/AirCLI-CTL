package port

// HostAccount is the control service's record of a host user airctl created
// (host_users): its kind (validate.KindHuman, KindBot or KindSystem).
type HostAccount struct {
	Name      string
	Kind      string
	CreatedAt int64
}

// HostAccountRepo stores the host users and groups airctl created
// (host_users, host_groups). Owned by control/app/account.
type HostAccountRepo interface {
	ListHostAccounts() ([]HostAccount, error)
	// GetHostAccount is fault.NotFound for a user airctl did not create.
	GetHostAccount(name string) (HostAccount, error)
	PutHostAccount(a HostAccount) error
	// DeleteHostAccount deletes the record; an unknown name is no error.
	DeleteHostAccount(name string) error
	ListHostGroups() ([]string, error)
	HasHostGroup(name string) (bool, error)
	// AddHostGroup records a group; recording it again is no error.
	AddHostGroup(name string, at int64) error
	// RemoveHostGroup deletes the record; an unknown name is no error.
	RemoveHostGroup(name string) error
}
