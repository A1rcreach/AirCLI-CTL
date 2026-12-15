// Package plugin is the control-plane side of the web console's plugins.
// So far it declares the plugin configuration items the console reads
// (platform.md §6.6): a user's risk detail and notification choice, the
// administrators' global allowances and allow/block rules.
package plugin

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
)

// rules is the syntax of one allow/block rule: allow or block, then a
// signer fingerprint (signer:<fingerprint>), a plugin id or id`version.
const rules = `(allow|block) (signer:[A-Za-z0-9:_-]{1,128}|[a-z0-9][a-z0-9._-]{0,63}(@[A-Za-z0-9._+-]{1,64})?)`

// Module is the plugin module: no operations yet, its items only.
type Module struct{}

// Name is the module name.
func (*Module) Name() string { return "plugin" }

// Ops is the module's operation table (none yet).
func (*Module) Ops() []module.OpDef { return nil }

// Settings declares the plugin items. The four allowances are Public:
// every account's console reads them to build a plugin's sandbox.
func (*Module) Settings() ds.Set {
	return ds.Set{Owner: "plugin", Items: []ds.Desc{
		// high-risk permissions are always shown in full, whatever this says
		{Key: "plugin.risk_detail", Scope: ds.Account, Kind: ds.Enum, Values: []string{"summary", "full"}, Default: `"full"`, Category: ds.Plugins, Order: 10},
		// a pending new permission is always notified, whatever this says
		{Key: "plugin.notify_events", Scope: ds.Account, Kind: ds.List, Values: []string{"installed", "updated", "permission_changed", "globally_disabled"},
			MaxItems: 4, Default: `["installed","updated","permission_changed","globally_disabled"]`, Category: ds.Plugins, Order: 20},
		{Key: "plugin.allow_forms", Scope: ds.System, Kind: ds.Bool, Default: "true", Category: ds.Plugins, Order: 10, Security: true, Public: true},
		{Key: "plugin.allow_popups", Scope: ds.System, Kind: ds.Bool, Default: "true", Category: ds.Plugins, Order: 20, Security: true, Public: true},
		{Key: "plugin.allow_external_origins", Scope: ds.System, Kind: ds.Bool, Default: "true", Category: ds.Plugins, Order: 30, Security: true, Public: true},
		{Key: "plugin.allow_inspector", Scope: ds.System, Kind: ds.Bool, Default: "true", Category: ds.Plugins, Order: 40, Security: true, Public: true},
		{Key: "plugin.rules", Scope: ds.System, Kind: ds.List, Pattern: rules, MaxItems: 200, Default: "[]", Category: ds.Plugins, Order: 50, Security: true},
	}}
}
