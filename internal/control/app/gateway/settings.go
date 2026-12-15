package gateway

import ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"

// Settings declares the site list's columns.
func (m *Module) Settings() ds.Set {
	return ds.Set{Owner: "gateway", Items: []ds.Desc{
		{Key: "gateway.columns", Scope: ds.Account, Kind: ds.List, Values: []string{"name", "domain", "upstream", "cert"}, MaxItems: 4,
			Default: `["name","domain","upstream","cert"]`, Category: ds.Lists, Order: 90},
	}}
}
