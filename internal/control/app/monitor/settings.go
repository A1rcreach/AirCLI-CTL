package monitor

import ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"

const (
	Enabled               ds.Key = "monitor.enabled"
	ResolveAfterComplete  ds.Key = "monitor.resolve_after_complete_scans"
	ResolvedRetainDays    ds.Key = "monitor.resolved_retain_days"
	RepeatAfterHours      ds.Key = "monitor.repeat_after_hours"
)

// Settings declares the control-plane-wide behavior monitor switches
// (global enable, resolve/retain/repeat). Per-service config lives on the
// service record; kind only supplies create-time defaults.
func (m *Module) Settings() ds.Set {
	return ds.Set{Owner: "monitor", Items: []ds.Desc{
		{Key: Enabled, Scope: ds.System, Kind: ds.Bool, Default: "true", Category: ds.Operations, Order: 10},
		{Key: ResolveAfterComplete, Scope: ds.System, Kind: ds.Int, Min: 1, Max: 10, Step: 1, Default: "2", Category: ds.Operations, Order: 20},
		{Key: ResolvedRetainDays, Scope: ds.System, Kind: ds.Int, Min: 1, Max: 365, Step: 1, Default: "30", Category: ds.Operations, Order: 30},
		{Key: RepeatAfterHours, Scope: ds.System, Kind: ds.Int, Min: 0, Max: 168, Step: 1, Default: "24", Category: ds.Operations, Order: 40},
	}}
}
