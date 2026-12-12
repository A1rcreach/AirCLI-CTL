package service

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
)

// Builtin is one of airctl's own services (the CTL service, the
// gateway). The service module only shows them side by side; each is
// managed by the module that owns it, named in Manage.
type Builtin struct {
	Name   string
	Unit   string
	Manage string
}

// builtinList is the overview of the built-in services' units.
func (m *Module) builtinList(c *module.Call) (any, error) {
	res := api.BuiltinListResult{Services: []api.BuiltinService{}}
	for _, b := range m.Builtins {
		st, err := m.HostUnits.Status(c.Ctx, b.Unit)
		if err != nil {
			return nil, err
		}
		res.Services = append(res.Services, api.BuiltinService{Name: b.Name, Unit: b.Unit, LoadState: st.LoadState,
			ActiveState: st.ActiveState, SubState: st.SubState, MainPID: st.MainPID, Manage: b.Manage})
	}
	return res, nil
}
