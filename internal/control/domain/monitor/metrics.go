package monitor

import "slices"

// Metric names one time series of a service.
type Metric string

// The metrics. A gauge is a value at its moment; a counter only grows
// (a query's rate turns it into per second).
const (
	MetricCPU      Metric = "cpu"      // CPU in use, cores (gauge)
	MetricMemory   Metric = "memory"   // resident memory, bytes (gauge)
	MetricPids     Metric = "pids"     // processes or threads (gauge)
	MetricIORead   Metric = "io_read"  // bytes read (counter)
	MetricIOWrite  Metric = "io_write" // bytes written (counter)
	MetricNetRx    Metric = "net_rx"   // bytes received (counter)
	MetricNetTx    Metric = "net_tx"   // bytes sent (counter)
	MetricRestarts Metric = "restarts" // restarts the runtime counted (counter)
	MetricUp       Metric = "up"       // 1 while every part runs, else 0 (gauge)
	MetricRunning  Metric = "running"  // parts running (gauge)
)

// Source is the collection part a metric comes from: the vital signs
// every runtime reports, or the resource sample a runtime may take.
type Source string

const (
	FromVitals Source = "vitals"
	FromSample Source = "sample"
)

// MetricDesc describes a metric to a page and to the collector.
type MetricDesc struct {
	Name    Metric `json:"name"`
	Unit    string `json:"unit"`
	Source  Source `json:"source"`
	Counter bool   `json:"counter"`
}

// Metrics is the metric table, in display order.
var Metrics = []MetricDesc{
	{MetricCPU, "cores", FromSample, false},
	{MetricMemory, "bytes", FromSample, false},
	{MetricPids, "count", FromSample, false},
	{MetricIORead, "bytes", FromSample, true},
	{MetricIOWrite, "bytes", FromSample, true},
	{MetricNetRx, "bytes", FromSample, true},
	{MetricNetTx, "bytes", FromSample, true},
	{MetricRestarts, "count", FromVitals, true},
	{MetricUp, "bool", FromVitals, false},
	{MetricRunning, "count", FromVitals, false},
}

// DefaultMetrics are collected when a configuration names none.
var DefaultMetrics = []Metric{MetricCPU, MetricMemory, MetricRestarts, MetricUp}

// Desc is a metric's description.
func Desc(m Metric) (MetricDesc, bool) {
	i := slices.IndexFunc(Metrics, func(d MetricDesc) bool { return d.Name == m })
	if i < 0 {
		return MetricDesc{}, false
	}
	return Metrics[i], true
}

// Point is one value of a metric at a moment (unix milliseconds).
type Point struct {
	Metric Metric
	At     int64
	Value  float64
}

// Usage is a resource sample; a counter the runtime does not keep is -1.
// CPURate is the CPU in use in nanocores when the runtime reports it
// (else -1: the rate comes from two CPUNanos readings).
type Usage struct {
	CPUNanos, CPURate, MemBytes, Pids int64
	IORead, IOWrite, NetRx, NetTx     int64
}

// Reading is one service's object at a moment as the collection layer
// read it: present or gone, its vital signs, and its sample when one was
// taken.
type Reading struct {
	At               int64 // unix milliseconds
	Present          bool
	Restarts         uint32
	Running, Desired int
	Usage            *Usage
}

// Points are the metrics want of r; prev, the service's previous
// reading, turns CPU time into cores. A metric the reading does not
// carry (no sample, an unkept counter, no previous CPU time) has no
// point: a gap, never a zero.
func (r Reading) Points(want []Metric, prev *Reading) []Point {
	var out []Point
	add := func(m Metric, v float64) { out = append(out, Point{Metric: m, At: r.At, Value: v}) }
	for _, m := range want {
		switch m {
		case MetricUp:
			up := 0.0
			if r.Present && r.Desired > 0 && r.Running >= r.Desired {
				up = 1
			}
			add(m, up)
		case MetricRunning:
			add(m, float64(r.Running))
		case MetricRestarts:
			if r.Present {
				add(m, float64(r.Restarts))
			}
		default:
			if v, ok := r.usage(m, prev); ok {
				add(m, v)
			}
		}
	}
	return out
}

func (r Reading) usage(m Metric, prev *Reading) (float64, bool) {
	u := r.Usage
	if u == nil {
		return 0, false
	}
	pick := func(v int64) (float64, bool) { return float64(v), v >= 0 }
	switch m {
	case MetricCPU:
		if u.CPURate >= 0 {
			return float64(u.CPURate) / 1e9, true
		}
		if prev == nil || prev.Usage == nil || prev.Usage.CPUNanos < 0 || u.CPUNanos < prev.Usage.CPUNanos || r.At <= prev.At {
			return 0, false
		}
		return float64(u.CPUNanos-prev.Usage.CPUNanos) / 1e9 / (float64(r.At-prev.At) / 1e3), true
	case MetricMemory:
		return pick(u.MemBytes)
	case MetricPids:
		return pick(u.Pids)
	case MetricIORead:
		return pick(u.IORead)
	case MetricIOWrite:
		return pick(u.IOWrite)
	case MetricNetRx:
		return pick(u.NetRx)
	case MetricNetTx:
		return pick(u.NetTx)
	}
	return 0, false
}
