package port

// LinkReload is one entry of the link key's hot-reload record.
type LinkReload struct {
	At      int64
	Version int
	Err     string
}

// LinkStatus is the link key as the daemon holds it: the current version,
// the previous one while its grace period lasts (0 otherwise) and the
// hot-reload record.
type LinkStatus struct {
	Current       int
	Previous      int
	PreviousUntil int64
	Reloads       []LinkReload
}

// LinkKeys is the shared key of the TCP links (CTL service, remote CLI):
// a versioned key file both ends hot-reload. Rotate writes the next
// version atomically; the ends pick it up through inotify and accept the
// previous version for the grace period. Implemented by adapter/linkkey.
type LinkKeys interface {
	Status() LinkStatus
	// FileVersion is the version currently in the key file.
	FileVersion() (int, error)
	// Rotate writes version FileVersion()+1 and returns it.
	Rotate() (int, error)
}
