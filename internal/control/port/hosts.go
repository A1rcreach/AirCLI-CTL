package port

// HostUser is a host account as the account store binds it.
type HostUser struct {
	Name string
	UID  uint32
}

// Directory looks up host accounts (never used to authenticate).
type Directory interface {
	User(name string) (HostUser, error)
}
