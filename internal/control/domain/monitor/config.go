// Package monitor is the control plane's monitoring model, in three
// layers that only meet through its types:
//
//   - collection: a Reading is one service's runtime object as the host
//     agent's collection adapters read it (state.collect: vital signs and
//     a resource sample); Points turns it into metric points.
//   - configuration and orchestration: Collect is what a page configures
//     per service (whether, how often, which metrics, how long kept),
//     Limits the system settings it is bounded by, Due the schedule.
//   - query and exposure: Query and Shape answer time series the same way
//     for a page (service.monitor.query) and for alert evaluation
//     (Evaluate over the same series).
//
// Global holds the behavior-monitor (findings) switches.
package monitor

// Global is the control-plane-wide behavior monitor switch and defaults.
type Global struct {
	Enabled              bool  `json:"enabled"`
	ResolveAfterComplete int   `json:"resolve_after_complete_scans"` // default 2
	ResolvedRetainDays   int   `json:"resolved_retain_days"`         // default 30
	RepeatAfterHours     int   `json:"repeat_after_hours"`           // default 24
	Revision             int64 `json:"revision"`
}

// Defaults returns the initial global monitor config.
func Defaults() Global {
	return Global{Enabled: true, ResolveAfterComplete: 2, ResolvedRetainDays: 30, RepeatAfterHours: 24}
}
