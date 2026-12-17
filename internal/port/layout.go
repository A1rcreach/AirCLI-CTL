package port

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
)

// RootCatalog answers the configured service roots (app/layout provides
// it as layout.roots): the one source the monitor, the plan executor and
// the observers read the roots and service directories from. The
// composition root injects it; a reader never falls back to defaults.
type RootCatalog interface {
	Catalog(ctx context.Context) (layout.Catalog, error)
}
