package port

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
)

// GatewayRepo stores the gateway sites (ctl.db gateway_sites) and what
// the gateway last ran successfully (gateway_applied, gateway_placed).
// Owned by control/app/gateway.
type GatewayRepo interface {
	ListSites() ([]gateway.Site, error)
	// GetSite is fault.NotFound for an unknown site.
	GetSite(name string) (gateway.Site, error)
	PutSite(s gateway.Site, at int64) error
	// DeleteSite is fault.NotFound for an unknown site.
	DeleteSite(name string) error
	// Applied is the last configuration the gateway loaded and passed
	// its health check with (ok false: none yet).
	Applied() (sites []gateway.Site, ok bool, err error)
	// PutApplied records the configuration that passed (sites, and per
	// certificate the placement it ran with: the one recorded before
	// becomes the previous one).
	PutApplied(sites []gateway.Site, placed []GatewayPlaced, at int64) error
	// ListPlaced is the current (and previous) placement of every
	// certificate of the last applied configuration, by name.
	ListPlaced() ([]GatewayPlaced, error)
}

// GatewayPlaced is one certificate's placement: the current one (the
// configuration that last passed ran with it) and the one before.
type GatewayPlaced struct {
	Name     string
	Current  GatewayCertRef
	Previous GatewayCertRef // zero: none
}

// GatewayCertRef is a placed certificate: the target it was placed at,
// the chain, the sha256 of its sealed key's public key (the daemon's
// reference) and of its leaf.
type GatewayCertRef struct {
	Target, Chain, KeyFingerprint, LeafFingerprint string
}

// GatewayCert is a certificate placed for the gateway: its name, the
// files the daemon wrote and the sha256 (hex) of the leaf's DER.
type GatewayCert struct {
	Name, Chain, Key, Fingerprint string
}

// GatewayPlacement is what a load runs with: the daemon's placement root
// and the certificates placed under it, by certificate name.
type GatewayPlacement struct {
	Root  string
	Certs map[string]GatewayCert
}

// Gateway is the gateway program as the CTL service drives it
// (control/adapter/caddy is the one implementation): it knows the
// program's management endpoint, its configuration format and how a
// certificate is named in it. It loads only what it renders itself from
// the model: no caller hands it configuration text. It holds no
// credential: the daemon places the key files, the configuration names
// their paths only.
type Gateway interface {
	// Startup is the configuration the program starts from: the fixed
	// global part (the management endpoint), no site.
	Startup() []byte
	// Load renders c with the placed certificates, has the program check
	// it (refusing any use of the placement root but the certificate
	// files) and makes it live without restarting the program.
	Load(ctx context.Context, c gateway.Config, p GatewayPlacement) error
	// Verify is the health check after a load: a TLS handshake with the
	// SNI of every site with a certificate must return the leaf placed
	// for it, and the running configuration must name its files. The
	// timeout and the attempts are bounded.
	Verify(ctx context.Context, c gateway.Config, p GatewayPlacement) error
}
