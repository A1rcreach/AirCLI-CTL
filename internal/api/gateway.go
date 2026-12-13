package api

// Gateway operations: the sites the gateway module serves and making the
// stored sites effective.
const (
	// OpGatewaySiteList lists the stored sites.
	OpGatewaySiteList Op = "gateway.site.list"
	// OpGatewaySiteSet creates or replaces a site.
	OpGatewaySiteSet Op = "gateway.site.set"
	// OpGatewaySiteDelete deletes a site.
	OpGatewaySiteDelete Op = "gateway.site.delete"
	// OpGatewayApply renders the stored sites, validates and installs the
	// gateway configuration and reloads the gateway service.
	OpGatewayApply Op = "gateway.apply"
	// OpGatewayStatus shows the gateway program's unit state.
	OpGatewayStatus Op = "gateway.status"
	// OpGatewayRestart restarts the gateway program, receipt first
	// (Receipt; the outcome is gateway.restarted or
	// gateway.restart_failed).
	OpGatewayRestart Op = "gateway.restart"
	// OpGatewayInstall installs the gateway: one plan checks its account and
	// program, writes the base unit the daemon renders from its
	// configuration and the hardening drop-in.
	OpGatewayInstall Op = "gateway.install"
	// OpGatewayUninstall uninstalls the gateway in one plan, the reverse
	// of install: stored sites and placed certificates, unit stopped and
	// disabled, drop-in, base unit and startup file. Refused while sites
	// are defined (AIR-CONFLICT); certificates stay (cert delete).
	OpGatewayUninstall Op = "gateway.uninstall"
)

// GatewayStatusResult is the gateway program's unit state and how many
// sites are stored.
type GatewayStatusResult struct {
	Unit        string `json:"unit"`
	LoadState   string `json:"load_state"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	MainPID     uint32 `json:"main_pid"`
	Sites       int    `json:"sites"`
	// Certs are the certificates of the configuration that last passed:
	// where each is placed and its leaf's sha256, and the placement
	// before it.
	Certs []GatewayPlacedCert `json:"certs"`
}

// GatewayPlacedCert is one certificate's current and previous placement.
type GatewayPlacedCert struct {
	Name                string `json:"name"`
	Target              string `json:"target"`
	Fingerprint         string `json:"fingerprint"`
	PreviousTarget      string `json:"previous_target,omitempty"`
	PreviousFingerprint string `json:"previous_fingerprint,omitempty"`
}

// GatewayRoute sends a path prefix to an upstream: "console" (the CTL
// service), a loopback "host:port" or "unix:/path".
type GatewayRoute struct {
	Path     string `json:"path"`
	Upstream string `json:"upstream"`
}

// GatewaySite is one set of host names with its routes; Cert names the
// site's certificate ("" = none issued yet: the site is not served over https, only the ACME challenge on port 80).
type GatewaySite struct {
	Name   string         `json:"name"`
	Hosts  []string       `json:"hosts"`
	Cert   string         `json:"cert"`
	Routes []GatewayRoute `json:"routes"`
}

// GatewaySiteSetParams creates or replaces a site.
type GatewaySiteSetParams struct {
	Site GatewaySite `json:"site"`
}

// GatewaySiteListResult lists the stored sites by name.
type GatewaySiteListResult struct {
	Sites []GatewaySite `json:"sites"`
}
