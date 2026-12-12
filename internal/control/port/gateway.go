package port

import "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"

// GatewayRepo stores the gateway sites (ctl.db gateway_sites). Owned by
// control/app/gateway.
type GatewayRepo interface {
	ListSites() ([]gateway.Site, error)
	// GetSite is fault.NotFound for an unknown site.
	GetSite(name string) (gateway.Site, error)
	PutSite(s gateway.Site, at int64) error
	// DeleteSite is fault.NotFound for an unknown site.
	DeleteSite(name string) error
}

// GatewayRenderer translates the gateway model into the gateway
// program's configuration (control/adapter/caddy is the one
// implementation): the sites only. The daemon adds what it fixes itself
// (the management endpoint) when it installs the configuration
// (proxy.apply). It is a pure translation and holds no credential.
type GatewayRenderer interface {
	Render(c gateway.Config) ([]byte, error)
}
