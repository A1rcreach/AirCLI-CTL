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

// opMetas builds the authorization metadata table from the control-plane
// operation table and the daemon metadata written into api.Spec.Meta.
// It fails closed if any non-control operation lacks valid contract metadata.
type opMetas struct {
	ops map[api.Op]module.OpDef
}

// daemonOpMetas parses api.Spec.Meta for every non-control-plane operation
// and reports every missing or invalid entry. Both Build startup validation
// and runtime OpMetas share this single source of truth.
func daemonOpMetas() (map[string]dpolicy.OpMeta, []string) {
	out := make(map[string]dpolicy.OpMeta, len(api.Ops))
	var problems []string
	for op, spec := range api.Ops {
		if op.Control() {
			continue
		}
		meta, ok := module.OpMetaOf(spec.Meta)
		if !ok {
			problems = append(problems, fmt.Sprintf("daemon op has missing or invalid contract OpMeta %q: %s", spec.Meta.Mode, op))
			continue
		}
		out[string(op)] = meta
	}
	return out, problems
}

func (m *opMetas) OpMetas(context.Context) (map[string]dpolicy.OpMeta, error) {
	out, problems := daemonOpMetas()
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), strings.Join(problems, "; "))
	}
	for op, def := range m.ops {
		out[string(op)] = def.Meta
	}
	return out, nil
}

func (m *opMetas) Fields() map[string][]string {
	out := map[string][]string{}
	for op, def := range m.ops {
		if len(def.Fields) > 0 {
			out[string(op)] = def.Fields
		}
	}
	return out
}
