package service

import ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"

// Settings declares the service pages' items: the list's columns (the
// list op's displayable fields) and width, the log view's defaults.
func (m *Module) Settings() ds.Set {
	return ds.Set{Owner: "service", Items: []ds.Desc{
		{Key: "service.columns", Scope: ds.Account, Kind: ds.List, Values: []string{"name", "phase", "runtime", "enabled", "changed_at", "drift"}, MaxItems: 6,
			Default: `["name","phase","runtime","enabled","changed_at","drift"]`, Category: ds.Lists, Order: 10},
		// the log tail's ceiling is state.logs'
		{Key: "service.logs_tail", Scope: ds.Account, Kind: ds.Enum, Values: []string{"100", "500", "1000", "2000"}, Default: `"500"`, Category: ds.Lists, Order: 20},
		{Key: "service.logs_timestamps", Scope: ds.Account, Kind: ds.Bool, Default: "true", Category: ds.Lists, Order: 30},
		{Key: "service.logs_wrap", Scope: ds.Account, Kind: ds.Bool, Default: "false", Category: ds.Lists, Order: 40},
		{Key: "service.list_width", Scope: ds.Account, Kind: ds.Int, Min: 280, Max: 640, Step: 20, Default: "360", Category: ds.Layout, Order: 30},
	}}
}
