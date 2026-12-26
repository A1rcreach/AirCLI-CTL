// Package wiring assembles the control plane's modules into one
// operation table.
package wiring

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

// Ops merges the modules' operation tables; every op is defined once,
// in the API table, and complete.
func Ops(mods ...module.Module) (map[api.Op]module.OpDef, error) {
	out := map[api.Op]module.OpDef{}
	for _, m := range mods {
		for _, d := range m.Ops() {
			if _, dup := out[d.Op]; dup {
				return nil, fmt.Errorf("operation %s defined twice (module %s)", d.Op, m.Name())
			}
			if _, ok := api.Ops[d.Op]; !ok {
				return nil, fmt.Errorf("operation %s of module %s is not in the API table", d.Op, m.Name())
			}
			if d.Handler == nil || d.Resource == nil || !api.ValidMode(d.Meta.Mode) || (d.Effect != module.Read && d.Effect != module.Write && d.Effect != module.SelfService) {
				return nil, fmt.Errorf("operation %s of module %s is incomplete", d.Op, m.Name())
			}
			if (d.Effect == module.Write) != (d.Confirm != api.ConfirmNone) {
				return nil, fmt.Errorf("confirmation tier %s does not fit operation %s", d.Confirm, d.Op)
			}
			if err := checkItemFilters(d); err != nil {
				return nil, fmt.Errorf("operation %s of module %s: %w", d.Op, m.Name(), err)
			}
			out[d.Op] = d
		}
	}
	return out, nil
}

// checkItemFilters enforces orthogonality between ListFilter and StreamFilter
// and rejects forwarded streaming operations that require per-item frame
// filtering (fail-closed, because ForwardOp only gates raw frames).
func checkItemFilters(d module.OpDef) error {
	if d.ListFilter != nil && d.StreamFilter != nil {
		return fmt.Errorf("cannot declare both ListFilter and StreamFilter")
	}
	if api.Ops[d.Op].Stream {
		if d.ListFilter != nil {
			return fmt.Errorf("stream op cannot declare ListFilter")
		}
		if d.StreamFilter != nil {
			if d.StreamFilter.ItemName == nil {
				return fmt.Errorf("StreamFilter must declare ItemName")
			}
			if d.Op.NodeLocal() {
				return fmt.Errorf("forwarded stream op cannot declare StreamFilter without remote frame filtering")
			}
		}
		return nil
	}
	if d.StreamFilter != nil {
		return fmt.Errorf("non-stream op cannot declare StreamFilter")
	}
	if d.ListFilter != nil && (d.ListFilter.Names == nil || d.ListFilter.Keep == nil) {
		return fmt.Errorf("ListFilter must declare Names and Keep")
	}
	return nil
}
