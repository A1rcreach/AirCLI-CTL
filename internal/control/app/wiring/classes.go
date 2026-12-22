package wiring

import (
	"context"
	"maps"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/policy"
	dpolicy "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// classes adapts host-agent class labels and control-plane OpDefs into the
// orthogonal policy.OpMeta table consumed by the sole PDP (app/authz) and
// policy management (app/policy).
type classes struct {
	daemon policy.OpMetas
	ops    map[api.Op]module.OpDef
}

func (c *classes) OpMetas(ctx context.Context) (map[string]dpolicy.OpMeta, error) {
	var out map[string]dpolicy.OpMeta
	if c.daemon != nil {
		d, err := c.daemon.OpMetas(ctx)
		if err != nil {
			return nil, err
		}
		out = maps.Clone(d)
	} else {
		out = map[string]dpolicy.OpMeta{}
	}
	for op, def := range c.ops {
		out[string(op)] = def.Meta
	}
	return out, nil
}

func (c *classes) Fields() map[string][]string {
	out := map[string][]string{}
	for op, def := range c.ops {
		if len(def.Fields) > 0 {
			out[string(op)] = def.Fields
		}
	}
	return out
}
