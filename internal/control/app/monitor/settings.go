package monitor

import (
	"context"
	"strconv"

	dm "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/monitor"
	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
)

const (
	Enabled              ds.Key = "monitor.enabled"
	ResolveAfterComplete ds.Key = "monitor.resolve_after_complete_scans"
	ResolvedRetainDays   ds.Key = "monitor.resolved_retain_days"
	RepeatAfterHours     ds.Key = "monitor.repeat_after_hours"
	// The collection limits every service's configuration is bounded by
	// (dm.Limits).
	CollectDefaultInterval ds.Key = "monitor.collect.default_interval_seconds"
	CollectMinInterval     ds.Key = "monitor.collect.min_interval_seconds"
	CollectRetentionDays   ds.Key = "monitor.collect.retention_days"
)

// Settings declares the control-plane-wide monitor behavior: the
// findings switches (enable, resolve/retain/repeat) and the collection
// limits a page's per-service configuration is clamped to. Per-service
// configuration lives on the service record.
func (m *Module) Settings() ds.Set {
	l := dm.DefaultLimits()
	return ds.Set{Owner: "monitor", Items: []ds.Desc{
		{Key: Enabled, Scope: ds.System, Kind: ds.Bool, Default: "true", Category: ds.Operations, Order: 10},
		{Key: ResolveAfterComplete, Scope: ds.System, Kind: ds.Int, Min: 1, Max: 10, Step: 1, Default: "2", Category: ds.Operations, Order: 20},
		{Key: ResolvedRetainDays, Scope: ds.System, Kind: ds.Int, Min: 1, Max: 365, Step: 1, Default: "30", Category: ds.Operations, Order: 30},
		{Key: RepeatAfterHours, Scope: ds.System, Kind: ds.Int, Min: 0, Max: 168, Step: 1, Default: "24", Category: ds.Operations, Order: 40},
		{Key: CollectDefaultInterval, Scope: ds.System, Kind: ds.Int, Min: 5, Max: dm.MaxInterval, Step: 5, Default: strconv.Itoa(l.DefaultInterval), Category: ds.Operations, Order: 50},
		{Key: CollectMinInterval, Scope: ds.System, Kind: ds.Int, Min: 5, Max: 300, Step: 5, Default: strconv.Itoa(l.MinInterval), Category: ds.Operations, Order: 60},
		{Key: CollectRetentionDays, Scope: ds.System, Kind: ds.Int, Min: 1, Max: dm.MaxRetention, Step: 1, Default: strconv.Itoa(l.DefaultRetention), Category: ds.Operations, Order: 70},
	}}
}

// limits are the collection limits as the settings say now.
func (m *Module) limits(ctx context.Context) dm.Limits {
	l := dm.DefaultLimits()
	if m.Values == nil {
		return l
	}
	if v, err := m.Values.Int(ctx, CollectDefaultInterval); err == nil && v > 0 {
		l.DefaultInterval = int(v)
	}
	if v, err := m.Values.Int(ctx, CollectMinInterval); err == nil && v > 0 {
		l.MinInterval = int(v)
	}
	if v, err := m.Values.Int(ctx, CollectRetentionDays); err == nil && v > 0 {
		l.DefaultRetention = int(v)
	}
	return l
}
