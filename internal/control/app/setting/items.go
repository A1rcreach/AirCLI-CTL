package setting

import ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"

// uiItems are the interface's own items (research-frontend-settings §6.1).
var uiItems = []ds.Desc{
	{Key: "ui.theme", Scope: ds.Account, Kind: ds.Enum, Values: []string{"system", "dark", "light", "glass", "violet", "slate", "lumen"}, Default: `"dark"`, Category: ds.Appearance, Order: 10},
	{Key: "ui.density", Scope: ds.Account, Kind: ds.Enum, Values: []string{"comfortable", "compact"}, Default: `"comfortable"`, Category: ds.Appearance, Order: 20},
	// scales rem: keeps frames steadier than the browser's zoom
	{Key: "ui.font_scale", Scope: ds.Account, Kind: ds.Int, Min: 90, Max: 125, Step: 5, Default: "100", Category: ds.Appearance, Order: 30},
	{Key: "ui.motion", Scope: ds.Account, Kind: ds.Enum, Values: []string{"system", "reduce"}, Default: `"system"`, Category: ds.Appearance, Order: 40},
	{Key: "ui.locale", Scope: ds.Account, Kind: ds.Enum, Values: []string{"auto", "zh-CN", "en"}, Default: `"auto"`, Category: ds.Locale, Order: 10},
	// a team reading the audit in one zone and format is common
	{Key: "ui.time_zone", Scope: ds.Account, Kind: ds.Enum, Values: []string{"local", "UTC"}, Default: `"local"`, Category: ds.Locale, Order: 20, Lockable: true},
	{Key: "ui.time_format", Scope: ds.Account, Kind: ds.Enum, Values: []string{"locale", "iso"}, Default: `"locale"`, Category: ds.Locale, Order: 30, Lockable: true},
	{Key: "ui.time_relative", Scope: ds.Account, Kind: ds.Bool, Default: "true", Category: ds.Locale, Order: 40},
	{Key: "ui.byte_unit", Scope: ds.Account, Kind: ds.Enum, Values: []string{"iec", "si"}, Default: `"iec"`, Category: ds.Locale, Order: 50},
	// how long a press-and-hold confirmation takes: an administrator may lock it or
	// set a floor; whether an operation needs one stays the op table's
	{Key: "ui.confirm_hold_ms", Scope: ds.Account, Kind: ds.Int, Min: 800, Max: 3000, Step: 100, Default: "1200", Category: ds.Interaction, Order: 10, Security: true, Lockable: true, Floor: true},
	// how a critical confirmation is given: pressing and holding (hold) or typing the
	// operation's name (type); either sends the same critical token
	{Key: "ui.confirm_method", Scope: ds.Account, Kind: ds.Enum, Values: []string{"hold", "type"}, Default: `"hold"`, Category: ds.Interaction, Order: 5, Security: true, Lockable: true},
	// two-key go-to bindings ("g s=services": the keys, then the module
	// id); none by default, each user binds their own
	{Key: "ui.shortcuts_go_to", Scope: ds.Account, Kind: ds.List, Pattern: `[a-z0-9]( [a-z0-9]){0,2}=[a-z][a-z0-9_-]{0,31}`, MaxItems: 50, Default: "[]", Category: ds.Interaction, Order: 50},
	{Key: "ui.tooltip_delay_ms", Scope: ds.Account, Kind: ds.Int, Min: 0, Max: 1500, Step: 100, Default: "300", Category: ds.Interaction, Order: 20},
	{Key: "ui.toast_duration_ms", Scope: ds.Account, Kind: ds.Int, Min: 3000, Max: 15000, Step: 1000, Default: "5000", Category: ds.Interaction, Order: 30},
	{Key: "ui.sidebar_collapsed", Scope: ds.Account, Kind: ds.Bool, Default: "false", Category: ds.Layout, Order: 10},
	{Key: "ui.inspector_open", Scope: ds.Account, Kind: ds.Bool, Default: "false", Category: ds.Layout, Order: 20},
}
