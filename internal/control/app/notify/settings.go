package notify

import ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"

// Settings declares the inbox's items: whether a new notification also
// pops up, and whether the account wants desktop notifications.
func (m *Module) Settings() ds.Set {
	return ds.Set{Owner: "notify", Items: []ds.Desc{
		{Key: "notify.toast_min_severity", Scope: ds.Account, Kind: ds.Enum, Values: []string{"off", "critical", "error", "warning", "info"}, Default: `"warning"`, Category: ds.Notifications, Order: 10},
		{Key: "notify.desktop", Scope: ds.Account, Kind: ds.Bool, Default: "false", Category: ds.Notifications, Order: 20},
	}}
}
