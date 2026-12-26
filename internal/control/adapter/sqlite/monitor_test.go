package sqlite

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Time-series points: one per service, metric and moment (a rewrite
// replaces), read by metric and range oldest first, pruned by age and
// dropped with their service.
func TestMetricPoints(t *testing.T) {
	t.Parallel()
	s := fresh(t)
	ctx := context.Background()
	write := func(f func(tx port.Tx) error) {
		t.Helper()
		if err := s.Write(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	list := func(id string, ms []string, since, until int64) []port.MetricPoint {
		t.Helper()
		var out []port.MetricPoint
		if err := s.Read(ctx, func(tx port.Tx) (err error) { out, err = tx.ListPoints(id, ms, since, until); return err }); err != nil {
			t.Fatal(err)
		}
		return out
	}
	write(func(tx port.Tx) error {
		return tx.PutPoints([]port.MetricPoint{{ServiceID: "a", Metric: "up", At: 20, Value: 1}, {ServiceID: "a", Metric: "up", At: 10, Value: 0}, {ServiceID: "a", Metric: "memory", At: 10, Value: 64}, {ServiceID: "b", Metric: "up", At: 10, Value: 1}, {ServiceID: "a", Metric: "up", At: 20, Value: 0}})
	})
	got := list("a", []string{"up"}, 0, 100)
	if len(got) != 2 || got[0].At != 10 || got[1].Value != 0 {
		t.Fatalf("%+v", got)
	}
	if got := list("a", nil, 15, 100); len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	write(func(tx port.Tx) error { _, err := tx.PrunePoints("a", 15); return err })
	if got := list("a", nil, 0, 100); len(got) != 1 || got[0].At != 20 {
		t.Fatalf("%+v", got)
	}
	write(func(tx port.Tx) error { _, err := tx.KeepPoints([]string{"b"}); return err })
	if len(list("a", nil, 0, 100)) != 0 || len(list("b", nil, 0, 100)) != 1 {
		t.Fatal("keep")
	}
}
