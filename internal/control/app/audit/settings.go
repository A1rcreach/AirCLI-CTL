package audit

import ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"

// Settings declares the audit page's items: its columns and the time
// range it opens with.
func (m *Module) Settings() ds.Set {
	return ds.Set{Owner: "audit", Items: []ds.Desc{
		{Key: "audit.columns", Scope: ds.Account, Kind: ds.List, Values: []string{"time", "account", "entry", "op", "target", "result", "request_id"}, MaxItems: 7,
			Default: `["time","account","entry","op","target","result","request_id"]`, Category: ds.Lists, Order: 50},
		{Key: "audit.default_range", Scope: ds.Account, Kind: ds.Enum, Values: []string{"1h", "24h", "7d", "30d"}, Default: `"24h"`, Category: ds.Lists, Order: 60},
	}}
}
