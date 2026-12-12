package port

import (
	"context"
)

// GatewayRuntime is the gateway program as the proxy.apply executor sees
// it (adapter/caddy is the one implementation): it composes the site
// blocks the CTL service rendered behind the fixed management endpoint,
// validates and loads a configuration through the program's management
// interface, and installs the file the program starts from. It holds no
// credential.
type GatewayRuntime interface {
	// Compose puts the fixed global part in front of the sites.
	Compose(sites []byte) []byte
	// Validate checks a configuration with the gateway program without
	// installing or loading it.
	Validate(ctx context.Context, conf []byte) error
	// Load makes a configuration live without restarting the gateway.
	Load(ctx context.Context, conf []byte) error
	// ConfigPath is the file Install writes (fixed by the configuration).
	ConfigPath() string
	// Install writes the configuration atomically, owned like its directory.
	Install(conf []byte) error
}
