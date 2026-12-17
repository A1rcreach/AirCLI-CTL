package monitor

import (
	"slices"
	"testing"
)

// A reading becomes points of the metrics asked: vitals always, sample
// metrics only when sampled and kept, CPU from the runtime's rate or two
// readings' CPU time; a gone object is down.
func TestReadingPoints(t *testing.T) {
	prev := Reading{At: 1000, Present: true, Usage: &Usage{CPUNanos: 1e9, CPURate: -1}}
	r := Reading{At: 3000, Present: true, Restarts: 2, Running: 1, Desired: 1,
		Usage: &Usage{CPUNanos: 2e9, CPURate: -1, MemBytes: 64, Pids: 3, IORead: -1, IOWrite: 5, NetRx: -1, NetTx: -1}}
	got := map[Metric]float64{}
	for _, p := range r.Points([]Metric{MetricCPU, MetricMemory, MetricIORead, MetricIOWrite, MetricRestarts, MetricUp, MetricRunning}, &prev) {
		got[p.Metric] = p.Value
		if p.At != 3000 {
			t.Fatal(p)
		}
	}
	want := map[Metric]float64{MetricCPU: 0.5, MetricMemory: 64, MetricIOWrite: 5, MetricRestarts: 2, MetricUp: 1, MetricRunning: 1}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
	if ps := r.Points([]Metric{MetricCPU}, nil); len(ps) != 0 {
		t.Fatal("cpu without a previous reading")
	}
	kube := Reading{At: 1, Present: true, Running: 2, Desired: 3, Usage: &Usage{CPURate: 250e6, CPUNanos: -1}}
	ps := kube.Points([]Metric{MetricCPU, MetricUp}, nil)
	if len(ps) != 2 || ps[0].Value != 0.25 || ps[1].Value != 0 {
		t.Fatalf("%v", ps)
	}
	gone := Reading{At: 1}.Points([]Metric{MetricUp, MetricRestarts, MetricMemory}, nil)
	if len(gone) != 1 || gone[0].Metric != MetricUp || gone[0].Value != 0 {
		t.Fatalf("%v", gone)
	}
}

// A configuration is validated alone and clamped under the limits.
func TestCollectConfig(t *testing.T) {
	l := Limits{DefaultInterval: 60, MinInterval: 10, DefaultRetention: 7}
	e := Collect{Enabled: true}.Effective(l)
	if e.Interval != 60 || e.Retention != 7 || !slices.Equal(e.Metrics, DefaultMetrics) || !e.Sampled() {
		t.Fatalf("%+v", e)
	}
	if e := (Collect{Interval: 2, Metrics: []Metric{MetricUp}}).Effective(l); e.Interval != 10 || e.Sampled() {
		t.Fatalf("%+v", e)
	}
	for _, bad := range []Collect{{Interval: -1}, {Interval: MaxInterval + 1}, {Retention: MaxRetention + 1},
		{Metrics: []Metric{"disk"}}, {Metrics: []Metric{MetricUp, MetricUp}}} {
		if bad.Validate() == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if err := (Collect{Interval: 30, Metrics: []Metric{MetricCPU}}).Validate(); err != nil {
		t.Fatal(err)
	}
}

// Due: never collected, or the interval passed.
func TestDue(t *testing.T) {
	ts := []Target{{ServiceID: "a", Collect: Collect{Interval: 10}}, {ServiceID: "b", Collect: Collect{Interval: 60}}, {ServiceID: "c", Collect: Collect{Interval: 10}}}
	last := map[string]int64{"a": 0, "b": 0}
	var ids []string
	for _, x := range Due(10_000, ts, last) {
		ids = append(ids, x.ServiceID)
	}
	if !slices.Equal(ids, []string{"a", "c"}) {
		t.Fatal(ids)
	}
}

func pts(m Metric, vs ...[2]float64) []Point {
	var out []Point
	for _, v := range vs {
		out = append(out, Point{Metric: m, At: int64(v[0]), Value: v[1]})
	}
	return out
}

// A query answers each metric asked, in order, within its range, folded
// by step; rate turns a counter into per second across a reset.
func TestQueryShape(t *testing.T) {
	q, err := Query{Metrics: []Metric{MetricMemory, MetricRestarts}}.Normalize(10_000_000)
	if err != nil || q.Since != 10_000_000-DefaultRange || q.Agg != AggAvg {
		t.Fatal(q, err)
	}
	if _, err := (Query{Since: 5, Until: 1}).Normalize(9); err == nil {
		t.Fatal("backwards range")
	}
	if q, _ := (Query{Last: 60}).Normalize(100_000); q.Since != 40_000 {
		t.Fatal(q)
	}
	if _, err := (Query{Agg: "p99"}).Normalize(9); err == nil {
		t.Fatal("unknown fold")
	}
	q = Query{Metrics: []Metric{MetricMemory, MetricRestarts}, Since: 0, Until: 100_000, Step: 60, Agg: AggMax}
	in := append(pts(MetricMemory, [2]float64{1000, 5}, [2]float64{30_000, 9}, [2]float64{61_000, 2}, [2]float64{200_000, 1}),
		pts(MetricCPU, [2]float64{1000, 1})...)
	ss := Shape(q, in)
	if len(ss) != 2 || ss[0].Metric != MetricMemory || ss[0].Unit != "bytes" || len(ss[1].Points) != 0 {
		t.Fatalf("%+v", ss)
	}
	if got := ss[0].Points; len(got) != 2 || got[0] != (Point{MetricMemory, 0, 9}) || got[1] != (Point{MetricMemory, 60_000, 2}) {
		t.Fatalf("%+v", got)
	}
	rate := Fold(pts(MetricRestarts, [2]float64{0, 3}, [2]float64{5000, 5}, [2]float64{10_000, 1}), 60_000, AggRate)
	if len(rate) != 1 || rate[0].Value != 0.3 { // +2, reset to 1: 3 over 10s
		t.Fatalf("%+v", rate)
	}
}

// A gauge rule fires once every point of its window breaches; a counter
// rule on its increase; an uncovered window never fires.
func TestAssess(t *testing.T) {
	a := Alert{Metric: MetricMemory, Op: Above, Threshold: 100, For: 60}
	ps := pts(MetricMemory, [2]float64{0, 150}, [2]float64{30_000, 200}, [2]float64{60_000, 120}, [2]float64{90_000, 130})
	v := Assess(a, ps, 90_000)
	if !v.Firing || v.Value != 130 || v.Since != 0 {
		t.Fatalf("%+v", v)
	}
	ps[3].Value = 90
	if Assess(a, ps, 90_000).Firing {
		t.Fatal("the newest point is fine")
	}
	if Assess(a, pts(MetricMemory, [2]float64{80_000, 500}), 90_000).Firing {
		t.Fatal("the window is not covered")
	}
	now := Alert{Metric: MetricUp, Op: Below, Threshold: 1}
	if v := Assess(now, pts(MetricUp, [2]float64{0, 1}, [2]float64{10, 0}), 10); !v.Firing || v.Since != 10 {
		t.Fatalf("%+v", v)
	}
	r := Alert{Metric: MetricRestarts, Op: Above, Threshold: 2, For: 60}
	if v := Assess(r, pts(MetricRestarts, [2]float64{0, 10}, [2]float64{30_000, 12}, [2]float64{60_000, 13}), 60_000); !v.Firing || v.Value != 3 {
		t.Fatalf("%+v", v)
	}
	if Assess(r, pts(MetricRestarts, [2]float64{0, 10}, [2]float64{60_000, 11}), 60_000).Firing {
		t.Fatal("one restart")
	}
	if err := CheckAlerts([]Alert{{Metric: "disk", Op: Above}}); err == nil {
		t.Fatal("unknown metric")
	}
	if err := CheckAlerts([]Alert{{Metric: MetricCPU, Op: "="}}); err == nil {
		t.Fatal("unknown op")
	}
	if a.String() != "memory > 100 for 60s" || a.Key("id") != "id:memory > 100 for 60s" {
		t.Fatal(a.String())
	}
}
