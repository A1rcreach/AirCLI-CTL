package module

import (
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
)

// WireRoots is a catalog's roots as the wire carries them (the one
// conversion: service.discovery.config.*, state.host, monitor.items).
func WireRoots(c layout.Catalog) []api.ServiceRoot {
	roots := c.Roots()
	out := make([]api.ServiceRoot, 0, len(roots))
	for _, r := range roots {
		ig := r.Ignore
		if ig == nil {
			ig = []string{}
		}
		out = append(out, api.ServiceRoot{Name: r.Name, Path: r.Path, Pattern: r.Pattern, Mode: string(r.Mode),
			MonitorDefault: r.MonitorDefault, Ignore: slices.Clone(ig), Default: r.Default, Builtin: r.Builtin})
	}
	return out
}

// DefaultHome is the name of a catalog's default root ("" when it has
// none).
func DefaultHome(c layout.Catalog) string {
	r, _ := c.Default()
	return r.Name
}
