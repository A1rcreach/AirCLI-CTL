package port

// LinkStatus is a link key as the control service holds it: the current
// version and the previous one while its grace period lasts (0 otherwise).
type LinkStatus struct {
	Current  int
	Previous int
}

// LinkKeys is the shared key of a TCP link (daemon link, remote CLI).
type LinkKeys interface {
	Status() LinkStatus
}
