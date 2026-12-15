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
	// OpGatewayStatus shows the gateway process (the control service's
	// child) and the placed certificates.
	OpGatewayStatus Op = "gateway.status"
)

// GatewayStatusResult is the gateway's process as the control service
// supervises it and how many sites are stored. Phase is starting,
// running, backoff (RetryAt is the next start) or stopped; Restarts
// counts the starts since the last stable run; Sandbox names the
// confinement ("" when the kernel offers none: the process does not
// start).
type GatewayStatusResult struct {
	Phase      string `json:"phase"`
	Generation uint64 `json:"generation"`
	PID        int    `json:"pid"`
	StartedAt  int64  `json:"started_at"`
	Restarts   int    `json:"restarts"`
	RetryAt    int64  `json:"retry_at,omitempty"`
	LastExit   string `json:"last_exit,omitempty"`
	Sandbox    string `json:"sandbox"`
	Sites      int    `json:"sites"`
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

// GatewayRoute sends a path prefix to an upstream: "console" (the control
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
