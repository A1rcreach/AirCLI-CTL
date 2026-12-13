package api

// CTL service operations (the "system" group) and the TCP link's names.
const (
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
