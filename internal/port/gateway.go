package port

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/gateway"
)

// GatewayRuntime is the gateway program as an executor (adapter/caddy is
// the one implementation): it
// renders the model into its configuration, validates a configuration
// with the program itself, and installs it. Starting and reloading the
// gateway service goes through the service's Backend. It holds no
// credential: the CTL service and the daemon authenticate.
type GatewayRuntime interface {
	// Render is a pure translation.
	Render(c gateway.Config) ([]byte, error)
	// Validate checks a rendered configuration without installing it.
	Validate(ctx context.Context, conf []byte) error
	// ConfigPath is the file Install writes (journal backups name it).
	ConfigPath() string
	// Install writes the configuration atomically, owned like its directory.
	Install(conf []byte) error
}
