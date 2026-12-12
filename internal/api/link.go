package api

// Link key operations (the "system" group): the shared key of the TCP
// links is versioned and hot-reloaded; rotation keeps the previous
// version valid for 30 seconds.
const (
	// OpSystemLinkStatus shows the link key versions and reload record.
	OpSystemLinkStatus Op = "system.link.status"
	// OpSystemLinkRotate writes the next link key version.
	OpSystemLinkRotate Op = "system.link.rotate"
	// OpSystemCTLRestart restarts the CTL service: the receipt (a
	// committed journal operation) is the reply; the restart follows it.
	OpSystemCTLRestart Op = "system.ctl.restart"
)

// LinkReload is one hot reload of the link key.
type LinkReload struct {
	At      int64  `json:"at"`
	Version int    `json:"version"`
	Error   string `json:"error,omitempty"`
}

// LinkStatusResult is the link key as the daemon holds it.
type LinkStatusResult struct {
	Current       int          `json:"current"`
	Previous      int          `json:"previous"`
	PreviousUntil int64        `json:"previous_until"`
	Reloads       []LinkReload `json:"reloads"`
}

// LinkRotateResult names the version now in the key file.
type LinkRotateResult struct {
	OpID    string `json:"op_id"`
	Version int    `json:"version"`
}

// CTLRestartResult is the receipt of a CTL service restart: the restart
// follows this reply (events ctl.restarted / ctl.restart_failed).
type CTLRestartResult struct {
	OpID    string `json:"op_id"`
	Unit    string `json:"unit"`
	Message string `json:"message"`
}
