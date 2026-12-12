package port

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/gateway"
)

// GatewayRuntime is the gateway program as an executor (adapter/caddy is
// the one implementation): it renders the model into its configuration,
// validates and loads a configuration through the program's management
// interface, and installs the file the program starts from. It holds no
// credential: the CTL service and the daemon authenticate.
type GatewayRuntime interface {
	// Render is a pure translation.
	Render(c gateway.Config) ([]byte, error)
	// Validate checks a rendered configuration with the gateway program
	// without installing or loading it.
	Validate(ctx context.Context, conf []byte) error
	// Load makes a configuration live without restarting the gateway.
	Load(ctx context.Context, conf []byte) error
	// ConfigPath is the file Install writes (journal backups name it).
	ConfigPath() string
	// Install writes the configuration atomically, owned like its directory.
	Install(conf []byte) error
}

// GatewayRepo stores the gateway sites. Owned by app/gateway.
type GatewayRepo interface {
	// ListSites returns every site sorted by name.
	ListSites() ([]gateway.Site, error)
	// GetSite is ErrNotFound for an unknown name.
	GetSite(name string) (gateway.Site, error)
	// PutSite creates or replaces a site.
	PutSite(s gateway.Site, at int64) error
	DeleteSite(name string) error
}
