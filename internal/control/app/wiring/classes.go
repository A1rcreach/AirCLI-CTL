package wiring

import (
	"context"
	"maps"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/policy"
	dpolicy "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// classes is the class of every operation a role may be permitted: the
// host agent's operations as it reports them, and the control plane's own
// from its operation table (the service module's ops live here).
type classes struct {
	daemon policy.Classes
	ops    map[api.Op]module.OpDef
}

func (c *classes) Classes(ctx context.Context) (map[string]dpolicy.Class, error) {
	d, err := c.daemon.Classes(ctx)
	if err != nil {
		return nil, err
	}
	out := maps.Clone(d)
	for op, def := range c.ops {
		out[string(op)] = def.Class
	}
	return out, nil
}
