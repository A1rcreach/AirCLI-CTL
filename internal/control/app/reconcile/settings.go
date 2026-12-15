package reconcile

import ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"

// FallbackSeconds is the period of the control service's fallback reconcile
// pass; daemon events trigger passes in between.
const FallbackSeconds ds.Key = "reconcile.fallback_seconds"

// Settings declares the fallback period. Events (unit state, owned drift,
// service changes) give immediacy; the fallback only catches what no event
// announced: under a minute would poll the host agent for nothing, over a day
// leaves silent drift too long.
func (m *Module) Settings() ds.Set {
	return ds.Set{Owner: "reconcile", Items: []ds.Desc{
		{Key: FallbackSeconds, Scope: ds.System, Kind: ds.Int, Min: 60, Max: 86400, Step: 1, Default: "600", Category: ds.Operations, Order: 10},
	}}
}
