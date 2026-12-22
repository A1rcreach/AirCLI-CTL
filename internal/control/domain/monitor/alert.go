package monitor

import (
	"fmt"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Op compares a metric with an alert's threshold.
type Op string

const (
	Above Op = ">"
	Below Op = "<"
)

// MaxAlerts bounds a service's alert rules; MaxFor an alert's window.
const (
	MaxAlerts = 16
	MaxFor    = 86400
)

// Alert is a threshold rule on one of a service's metrics: a gauge
// breaches when its value is Op Threshold for every point of the last For
// seconds (0 = the newest point); a counter when its increase over the
// window is (the window is at least one collection interval).
type Alert struct {
	Metric    Metric  `json:"metric"`
	Op        Op      `json:"op"`
	Threshold float64 `json:"threshold"`
	For       int     `json:"for_seconds"`
}

// Validate refuses an unknown metric or comparison or a window out of
// range.
func (a Alert) Validate() error {
	if _, ok := Desc(a.Metric); !ok {
		return fault.User(fault.Invalid, "err.detail.service.alert_unknown_metric", map[string]string{"metric": fmt.Sprint(a.Metric)}, "alert: unknown metric %q", a.Metric)
	}
	if a.Op != Above && a.Op != Below {
		return fault.User(fault.Invalid, "err.detail.service.alert_op_must_be_or", nil, "alert: op must be > or <")
	}
	if a.For < 0 || a.For > MaxFor {
		return fault.User(fault.Invalid, "err.detail.service.alert_for_must_be_0_seconds", map[string]string{"name": fmt.Sprint(MaxFor)}, "alert: for must be 0..%d seconds", MaxFor)
	}
	return nil
}

// CheckAlerts validates a service's rules.
func CheckAlerts(as []Alert) error {
	if len(as) > MaxAlerts {
		return fault.User(fault.Invalid, "err.detail.service.at_most_alert_rules", map[string]string{"most": fmt.Sprint(MaxAlerts)}, "at most %d alert rules", MaxAlerts)
	}
	for _, a := range as {
		if err := a.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// String is the rule as a person reads it ("cpu > 0.9 for 300s").
func (a Alert) String() string {
	s := string(a.Metric) + " " + string(a.Op) + " " + strconv.FormatFloat(a.Threshold, 'g', -1, 64)
	if a.For > 0 {
		s += fmt.Sprintf(" for %ds", a.For)
	}
	return s
}

// Key names the rule of a service (its dedupe key).
func (a Alert) Key(serviceID string) string { return serviceID + ":" + a.String() }

// Window is the range an evaluation reads (milliseconds before now):
// the rule's window and one collection interval to anchor it.
func (a Alert) Window(interval int) int64 { return int64(a.For+2*max(interval, 1)) * 1000 }

// Verdict is an assessment: whether the rule fires, the value it judged
// and since when it breaches (unix milliseconds; 0 = it does not).
type Verdict struct {
	Firing bool
	Value  float64
	Since  int64
}

// Assess judges a rule on its metric's sorted points at now.
func Assess(a Alert, ps []Point, now int64) Verdict {
	if len(ps) == 0 {
		return Verdict{}
	}
	d, _ := Desc(a.Metric)
	from := now - int64(a.For)*1000
	anchor := len(ps) - 1 // the newest point at or before the window's start
	if a.For > 0 {
		anchor = -1
		for i, p := range ps {
			if p.At <= from {
				anchor = i
			}
		}
		if anchor < 0 {
			return Verdict{Value: ps[len(ps)-1].Value} // the window is not covered yet
		}
	}
	if d.Counter {
		inc := Increase(ps[anchor:])
		if a.For == 0 && len(ps) > 1 {
			inc = Increase(ps[len(ps)-2:])
		}
		if a.breaches(inc) {
			return Verdict{Firing: true, Value: inc, Since: ps[anchor].At}
		}
		return Verdict{Value: inc}
	}
	for _, p := range ps[anchor:] {
		if !a.breaches(p.Value) {
			return Verdict{Value: ps[len(ps)-1].Value}
		}
	}
	since := ps[anchor].At
	for i := anchor - 1; i >= 0 && a.breaches(ps[i].Value); i-- {
		since = ps[i].At
	}
	return Verdict{Firing: true, Value: ps[len(ps)-1].Value, Since: since}
}

func (a Alert) breaches(v float64) bool {
	if a.Op == Above {
		return v > a.Threshold
	}
	return v < a.Threshold
}
