// Package wiring assembles the control plane's modules into one op table.
package wiring

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

// Ops builds the op table of mods, refusing an operation defined twice,
// without params or handler, or of no known effect.
func Ops(mods ...module.Module) (map[api.Op]module.OpDef, error) {
	out := map[api.Op]module.OpDef{}
	for _, m := range mods {
		for _, d := range m.Ops() {
			if _, dup := out[d.Op]; dup {
				return nil, fmt.Errorf("operation %s defined twice (module %s)", d.Op, m.Name())
			}
			if d.Params == nil || d.Handler == nil || (d.Effect != module.Read && d.Effect != module.Write) {
				return nil, fmt.Errorf("operation %s of module %s is incomplete", d.Op, m.Name())
			}
			out[d.Op] = d
		}
	}
	return out, nil
}
