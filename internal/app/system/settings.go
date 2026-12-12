package system

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
)

// settings is the System section: the configured settings and each
// configured link's key versions.
func (m *Module) settings(c *module.Call) (any, error) {
	res := m.Settings
	res.Links = []api.LinkSummary{}
	for _, name := range []string{api.LinkCTL, api.LinkRemote} {
		if k, ok := m.Links[name]; ok {
			st := k.Status()
			res.Links = append(res.Links, api.LinkSummary{Link: name, Current: st.Current, Previous: st.Previous})
		}
	}
	return res, nil
}
