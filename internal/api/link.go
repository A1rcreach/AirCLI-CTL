package api

// Link key operations (the "system" group): the shared key of the TCP
// links is versioned and hot-reloaded; rotation keeps the previous
// version valid for 30 seconds.
const (
	// OpSystemLinkStatus shows the link key versions and reload record.
	OpSystemLinkStatus Op = "system.link.status"
	// OpSystemLinkRotate writes the next link key version.
	OpSystemLinkRotate Op = "system.link.rotate"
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
