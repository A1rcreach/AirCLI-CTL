package monitor

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Agg is how a query folds the points of a step.
type Agg string

const (
	AggAvg  Agg = "avg"
	AggMax  Agg = "max"
	AggMin  Agg = "min"
	AggLast Agg = "last"
	// AggRate is a counter's increase per second over the step (a reset,
	// a value that went down, starts over).
	AggRate Agg = "rate"
)

// Aggs lists the folds.
var Aggs = []Agg{AggAvg, AggMax, AggMin, AggLast, AggRate}

// Query bounds: the longest range, the most points a series answers.
const (
	MaxRange  = int64(MaxRetention) * 86400 * 1000
	MaxPoints = 2000
	// DefaultRange is the range of a query that names no start (1 hour).
	DefaultRange = int64(3600 * 1000)
)

// Query asks a service's series: metrics, a range (unix milliseconds;
// Until 0 = now, Since 0 = Last seconds before Until, or DefaultRange),
// a step (seconds; 0 = every point) and its fold (default avg).
type Query struct {
	Metrics      []Metric
	Since, Until int64
	Last         int
	Step         int
	Agg          Agg
}

// Normalize fills the defaults and refuses what cannot be answered.
func (q Query) Normalize(now int64) (Query, error) {
	if q.Until == 0 {
		q.Until = now
	}
	if q.Last < 0 {
		return q, fault.User(fault.Invalid, "err.detail.service.last_must_not_be_negative", nil, "last must not be negative")
	}
	if q.Since == 0 {
		q.Since = q.Until - cmp.Or(int64(q.Last)*1000, DefaultRange)
	}
	if q.Since > q.Until || q.Until-q.Since > MaxRange {
		return q, fault.User(fault.Invalid, "err.detail.service.range_run_forward_span_most_days", map[string]string{"most": fmt.Sprint(MaxRetention)}, "range must run forward and span at most %d days", MaxRetention)
	}
	if q.Step < 0 {
		return q, fault.User(fault.Invalid, "err.detail.service.step_must_not_be_negative", nil, "step must not be negative")
	}
	if q.Agg == "" {
		q.Agg = AggAvg
	}
	if !slices.Contains(Aggs, q.Agg) {
		return q, fault.User(fault.Invalid, "err.detail.service.unknown_aggregation", map[string]string{"aggregation": fmt.Sprint(q.Agg)}, "unknown aggregation %q", q.Agg)
	}
	for _, m := range q.Metrics {
		if _, ok := Desc(m); !ok {
			return q, fault.User(fault.Invalid, "err.detail.service.unknown_metric", map[string]string{"metric": fmt.Sprint(m)}, "unknown metric %q", m)
		}
	}
	return q, nil
}

// Series is one metric's answer.
type Series struct {
	Metric Metric
	Unit   string
	Points []Point
}

// Shape answers q from the stored points (any order): one series per
// metric of q, in its order, each folded by step and cut to the newest
// MaxPoints.
func Shape(q Query, pts []Point) []Series {
	by := map[Metric][]Point{}
	for _, p := range pts {
		if p.At >= q.Since && p.At <= q.Until {
			by[p.Metric] = append(by[p.Metric], p)
		}
	}
	out := make([]Series, 0, len(q.Metrics))
	for _, m := range q.Metrics {
		d, _ := Desc(m)
		ps := by[m]
		slices.SortFunc(ps, func(a, b Point) int { return cmp.Compare(a.At, b.At) })
		if q.Step > 0 {
			ps = Fold(ps, int64(q.Step)*1000, q.Agg)
		}
		if len(ps) > MaxPoints {
			ps = ps[len(ps)-MaxPoints:]
		}
		out = append(out, Series{Metric: m, Unit: d.Unit, Points: ps})
	}
	return out
}

// Fold groups sorted points into steps (each at its step's start) and
// folds each step by agg.
func Fold(ps []Point, step int64, agg Agg) []Point {
	var out []Point
	for i := 0; i < len(ps); {
		start := ps[i].At - ps[i].At%step
		j := i
		for j < len(ps) && ps[j].At < start+step {
			j++
		}
		out = append(out, Point{Metric: ps[i].Metric, At: start, Value: fold(ps[i:j], agg)})
		i = j
	}
	return out
}

func fold(ps []Point, agg Agg) float64 {
	switch agg {
	case AggMax:
		v := ps[0].Value
		for _, p := range ps {
			v = max(v, p.Value)
		}
		return v
	case AggMin:
		v := ps[0].Value
		for _, p := range ps {
			v = min(v, p.Value)
		}
		return v
	case AggLast:
		return ps[len(ps)-1].Value
	case AggRate:
		return Increase(ps) / max(float64(ps[len(ps)-1].At-ps[0].At)/1e3, 1)
	}
	sum := 0.0
	for _, p := range ps {
		sum += p.Value
	}
	return sum / float64(len(ps))
}

// Increase is how much a counter grew over sorted points; a value that
// went down is a reset and counts from zero.
func Increase(ps []Point) float64 {
	inc := 0.0
	for i := 1; i < len(ps); i++ {
		if d := ps[i].Value - ps[i-1].Value; d >= 0 {
			inc += d
		} else {
			inc += ps[i].Value
		}
	}
	return inc
}
