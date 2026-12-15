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
			if d.Handler == nil || d.Resource == nil || d.Class.String() == "invalid" || (d.Effect != module.Read && d.Effect != module.Write && d.Effect != module.Personal) {
				return nil, fmt.Errorf("operation %s of module %s is incomplete", d.Op, m.Name())
			}
			if (d.Effect == module.Write) != (d.Confirm != module.ConfirmNone) {
				return nil, fmt.Errorf("confirmation tier %s does not fit operation %s", d.Confirm, d.Op)
			}
			out[d.Op] = d
		}
	}
	return out, nil
}
