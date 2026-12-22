package wiring

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dpolicy "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// classes builds the authorization metadata table from the control-plane
// operation table and the daemon classes written into api.Spec.Class.
// It fails closed if any non-control operation lacks a valid contract class.
type classes struct {
	ops map[api.Op]module.OpDef
}

// daemonClasses parses api.Spec.Class for every non-control-plane operation
// and reports every missing or invalid entry. Both Build startup validation
// and runtime OpMetas share this single source of truth.
func daemonClasses() (map[string]dpolicy.OpMeta, []string) {
	out := make(map[string]dpolicy.OpMeta, len(api.Ops))
	var problems []string
	for op, spec := range api.Ops {
		if op.Control() {
			continue
		}
		meta, ok := module.OpMetaOf(spec.Class)
		if !ok {
			problems = append(problems, fmt.Sprintf("daemon op has missing or invalid contract class %q: %s", spec.Class.Mode, op))
			continue
		}
		out[string(op)] = meta
	}
	return out, problems
}

func (c *classes) OpMetas(context.Context) (map[string]dpolicy.OpMeta, error) {
	out, problems := daemonClasses()
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), strings.Join(problems, "; "))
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
