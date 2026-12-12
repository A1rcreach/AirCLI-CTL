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
)

// GatewayRoute sends a path prefix to an upstream: "console" (the CTL
// service), a loopback "host:port" or "unix:/path".
type GatewayRoute struct {
	Path     string `json:"path"`
	Upstream string `json:"upstream"`
}

// GatewaySite is one set of host names with its routes; Cert names the
// site's certificate ("" = the gateway's default).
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
