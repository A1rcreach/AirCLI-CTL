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
			if err := checkItems(d); err != nil {
				return nil, fmt.Errorf("operation %s of module %s: %w", d.Op, m.Name(), err)
			}
			out[d.Op] = d
		}
	}
	return out, nil
}

// checkItems enforces the two shapes of OpDef.Items:
//   - a stream filters each emitted frame by Items.ItemName and never
//     post-filters a terminal result, so it declares ItemName only;
//   - a list post-filters its result by Items.Names and Items.Keep and
//     never filters frames, so it declares both and no ItemName.
//
// Any other combination is a registration error, refused at startup.
func checkItems(d module.OpDef) error {
	it := d.Items
	if it == nil {
		return nil
	}
	if api.Ops[d.Op].Stream {
		if it.ItemName == nil || it.Names != nil || it.Keep != nil || it.LoadFacts != nil {
			return fmt.Errorf("stream Items must declare ItemName only")
		}
		return nil
	}
	if it.ItemName != nil || it.Names == nil || it.Keep == nil {
		return fmt.Errorf("list Items must declare Names and Keep, and no ItemName")
	}
	return nil
}
