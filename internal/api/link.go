package api

// control service operations (the "system" group) and the TCP link's names.
const (
	// OpSystemControlRestart restarts the control service: the receipt (a
	// committed journal operation) is the reply; the restart follows it.
	OpSystemControlRestart Op = "system.control.restart"
	// OpSystemControlRekey rotates the control service's master key: the host agent
	// seals a next key, the CTL unit loads both and restarts (receipt
	// first); the control service reseals its records at start.
	OpSystemControlRekey Op = "system.control.rekey"
	// OpSystemControlRekeyPromote (the control service, after resealing) makes the
	// next key current and restarts the control service (receipt first);
	// without a next key it answers success.
	OpSystemControlRekeyPromote Op = "system.control.rekey.promote"
)

// Receipt is the receipt of a receipt-first operation (the restart of
// the control service, its master key rotation): the work follows this reply
// and its outcome is an event (control.restarted / control.restart_failed).
type Receipt struct {
	OpID    string `json:"op_id"`
	Unit    string `json:"unit"`
	Message string `json:"message"`
}

// LinkServerName is the name in the host agent's server certificate on a
// mutual TLS link: the client verifies the host agent by it, whatever address
// it dials.
const LinkServerName = "airctld"
