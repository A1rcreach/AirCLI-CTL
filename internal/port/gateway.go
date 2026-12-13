package port

import (
	"context"
)

// GatewayRuntime is the gateway program as the daemon sees it
// (adapter/caddy is the one implementation): the file it starts from
// holds only the fixed management endpoint (Startup, Install); the site
// blocks the CTL service rendered are composed behind it with the paths
// of the placed certificates (Compose) and loaded through the program's
// management interface. It holds no credential.
type GatewayRuntime interface {
	// Startup is the configuration the program starts from: the fixed
	// global part only, no site.
	Startup() []byte
	// Compose puts the fixed global part in front of the sites and turns
	// each certificate marker into the files placed for it: certs maps a
	// certificate name to the path of its files without the extension
	// (.crt, .key).
	Compose(sites []byte, certs map[string]string) ([]byte, error)
	// Validate checks a configuration with the gateway program without
	// installing or loading it.
	Validate(ctx context.Context, conf []byte) error
	// Load makes a configuration live without restarting the gateway.
	Load(ctx context.Context, conf []byte) error
	// ConfigPath is the file Install writes (fixed by the configuration).
	ConfigPath() string
	// Install writes the startup configuration atomically, owned like its
	// directory.
	Install(conf []byte) error
}
