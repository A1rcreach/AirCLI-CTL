package api

// Link key operations (the "system" group): each TCP link's key (see
// LinkCTL, LinkRemote) is versioned and hot-reloaded; rotation keeps the
// previous version valid for 30 seconds.
const (
	// OpSystemLinkStatus shows a link key's versions and reload record.
	OpSystemLinkStatus Op = "system.link.status"
	// OpSystemLinkRotate writes a link key's next version.
	OpSystemLinkRotate Op = "system.link.rotate"
	// OpSystemCTLRestart restarts the CTL service: the receipt (a
	// committed journal operation) is the reply; the restart follows it.
	OpSystemCTLRestart Op = "system.ctl.restart"
	// OpSystemCTLRekey rotates the CTL service's master key: the daemon
	// seals a next key, the CTL unit loads both and restarts (receipt
	// first); the CTL service reseals its records at start.
	OpSystemCTLRekey Op = "system.ctl.rekey"
	// OpSystemCTLRekeyPromote (the CTL service, after resealing) makes the
	// next key current and restarts the CTL service (receipt first);
	// without a next key it answers success.
	OpSystemCTLRekeyPromote Op = "system.ctl.rekey.promote"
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

// Receipt is the receipt of a receipt-first operation (the restart of
// the CTL service or the gateway, the gateway's uninstall): the work
// follows this reply and its outcome is an event (<module>.restarted /
// <module>.restart_failed, gateway.uninstalled / gateway.uninstall_failed).
type Receipt struct {
	OpID    string `json:"op_id"`
	Unit    string `json:"unit"`
	Message string `json:"message"`
}

// LinkServerName is the name in the daemon's server certificate on a
// mutual TLS link: the client verifies the daemon by it, whatever address
// it dials.
const LinkServerName = "airctld"
