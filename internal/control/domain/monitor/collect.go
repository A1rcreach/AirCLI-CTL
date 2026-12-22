package monitor

import (
	"fmt"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Limits bound every service's collection: the system settings a page's
// configuration is clamped to (control/app/monitor reads them).
type Limits struct {
	DefaultInterval  int // seconds, when a configuration says none
	MinInterval      int // seconds, the fastest any service is read
	DefaultRetention int // days, when a configuration says none
}

// MaxRetention is the longest a point is kept (days); MaxInterval the
// slowest a service is read (seconds).
const (
	MaxRetention = 90
	MaxInterval  = 3600
)

// DefaultLimits are the settings' defaults.
func DefaultLimits() Limits { return Limits{DefaultInterval: 60, MinInterval: 10, DefaultRetention: 7} }

// Collect is a service's collection as a page configures it: whether it
// is collected, how often (seconds; 0 = the default), which metrics
// (none = DefaultMetrics) and how long points are kept (days; 0 = the
// default).
type Collect struct {
	Enabled   bool     `json:"enabled"`
	Interval  int      `json:"interval_seconds"`
	Metrics   []Metric `json:"metrics"`
	Retention int      `json:"retention_days"`
}

// Validate refuses what no limits make valid: an unknown or repeated
// metric, a negative or too slow interval, a retention beyond the
// maximum.
func (c Collect) Validate() error {
	if c.Interval < 0 || c.Interval > MaxInterval {
		return fault.User(fault.Invalid, "err.detail.service.collection_interval_must_be_0_seconds", map[string]string{"name": fmt.Sprint(MaxInterval)}, "collection interval must be 0..%d seconds", MaxInterval)
	}
	if c.Retention < 0 || c.Retention > MaxRetention {
		return fault.User(fault.Invalid, "err.detail.service.retention_must_be_0_days", map[string]string{"name": fmt.Sprint(MaxRetention)}, "retention must be 0..%d days", MaxRetention)
	}
	for i, m := range c.Metrics {
		if _, ok := Desc(m); !ok {
			return fault.User(fault.Invalid, "err.detail.service.unknown_metric", map[string]string{"metric": fmt.Sprint(m)}, "unknown metric %q", m)
		}
		if slices.Contains(c.Metrics[:i], m) {
			return fault.User(fault.Invalid, "err.detail.service.metric_named_twice", map[string]string{"metric": fmt.Sprint(m)}, "metric %s named twice", m)
		}
	}
	return nil
}

// Effective is c under l: defaults filled in, the interval no faster
// than the minimum.
func (c Collect) Effective(l Limits) Collect {
	if c.Interval == 0 {
		c.Interval = l.DefaultInterval
	}
	c.Interval = min(max(c.Interval, l.MinInterval, 1), MaxInterval)
	if c.Retention == 0 {
		c.Retention = l.DefaultRetention
	}
	c.Retention = min(max(c.Retention, 1), MaxRetention)
	if len(c.Metrics) == 0 {
		c.Metrics = slices.Clone(DefaultMetrics)
	}
	return c
}

// Sampled is whether c needs a resource sample (a metric of FromSample).
func (c Collect) Sampled() bool {
	return slices.ContainsFunc(c.Metrics, func(m Metric) bool {
		d, _ := Desc(m)
		return d.Source == FromSample
	})
}

// Target is one service the orchestrator collects: its effective
// collection and its alert rules.
type Target struct {
	ServiceID, Name string
	Collect         Collect
	Alerts          []Alert
}

// Due are the targets whose interval has passed since their last
// collection (last: unix milliseconds by service ID; never = due).
func Due(now int64, ts []Target, last map[string]int64) []Target {
	var out []Target
	for _, t := range ts {
		at, seen := last[t.ServiceID]
		if !seen || now-at >= int64(t.Collect.Interval)*1000 {
			out = append(out, t)
		}
	}
	return out
}
