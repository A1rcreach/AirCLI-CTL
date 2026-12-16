// Package monitor holds control-plane behavior-monitor configuration.
// It is separate from the service runtime contract (listen ports live on
// service.Spec). Global enable gates all behavior monitoring; per-service
// config holds paths and external deps. Kind supplies create-time defaults
// only (MonitorByDefault), not a live inheritance layer.
package monitor

// Global is the control-plane-wide behavior monitor switch and defaults.
type Global struct {
	Enabled              bool     `json:"enabled"`
	ResolveAfterComplete int      `json:"resolve_after_complete_scans"` // default 2
	ResolvedRetainDays   int      `json:"resolved_retain_days"`         // default 30
	RepeatAfterHours     int      `json:"repeat_after_hours"`           // default 24
	// Directories are optional extra discovery roots (advanced; default empty).
	// Default discovery is enabled kind directories under the install root.
	Directories []string `json:"directories"`
	Revision    int64    `json:"revision"`
}

// Service is per-service behavior monitor settings (not the runtime contract).
type Service struct {
	ServiceID    string   `json:"service_id"`
	Name         string   `json:"name"` // current handle; lookups may use name
	Enabled      bool     `json:"enabled"`
	Paths        []string `json:"paths"`
	ExternalDeps []string `json:"external_deps"`
	// History is optional background resource sampling (simplified vs GPT instance CRUD).
	History  History `json:"history"`
	Revision int64   `json:"revision"`
}

// History is optional per-service resource history sampling.
type History struct {
	Enabled      bool   `json:"enabled"`
	Interval     string `json:"interval"`      // e.g. 30s
	RawRetention string `json:"raw_retention"` // e.g. 7d
	Aggregate    string `json:"aggregate"`     // e.g. 1h; empty = no aggregate
	AggRetention string `json:"agg_retention"`
}

// Defaults returns the initial global monitor config.
func Defaults() Global {
	return Global{Enabled: true, ResolveAfterComplete: 2, ResolvedRetainDays: 30, RepeatAfterHours: 24, Directories: []string{}}
}
