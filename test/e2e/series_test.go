package e2e_test

import (
	"context"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// The three monitoring layers end to end: a service's collection and
// alert rules as a page sets them; the orchestrator reads it through the
// host agent's collection adapter at its interval; the query layer
// answers the page and the alert evaluation alike (a rule fires while the
// container is missing and resolves once it runs).
func TestMonitorSeriesAndAlerts(t *testing.T) {
	t.Parallel()
	clk := &hostfake.Clock{}
	clk.Set(time.Unix(1_800_000_000, 0))
	w := world.NewWith(t, world.Options{Clock: clk})
	st := dockerState()
	st.Images = append(st.Images, fakedocker.Image{ID: "sha256:" + strings.Repeat("d", 64), Tags: []string{"redis:7"}, Size: 1 << 20, Created: 1796000000})
	w.StartDocker(st, fakedocker.Options{})
	ctx := context.Background()

	var cat api.MonitorCatalogResult
	w.Must("alice", api.OpServiceMonitorCatalog, api.Empty{}, &cat)
	if cat.Limits.DefaultIntervalSeconds != 60 || cat.Limits.MinIntervalSeconds != 10 || len(cat.Metrics) == 0 {
		t.Fatalf("catalog %+v", cat)
	}

	var list api.ServiceTemplateListResult
	w.Must("bob", api.OpServiceTemplateList, api.Empty{}, &list)
	var spec api.ServiceSpec
	for _, tpl := range list.Templates {
		if tpl.ID == "redis" {
			spec = tpl.Spec
		}
	}
	spec.Name = "cache"
	bad := api.ServiceMonitorConfig{Collect: api.ServiceCollectConfig{Enabled: true, Metrics: []string{"disk"}}}
	if err := w.As("alice", api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: spec, Monitor: bad}, nil); err == nil || !strings.Contains(err.Error(), "err.detail.service.unknown_metric") {
		t.Fatalf("an unknown metric: %v", err)
	}
	mon := api.ServiceMonitorConfig{Collect: api.ServiceCollectConfig{Enabled: true, IntervalSeconds: 30, Metrics: []string{"memory", "up", "restarts"}},
		Alerts: []api.MonitorAlertRule{{Metric: "up", Op: "<", Threshold: 1}}}
	w.Must("alice", api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: spec, Monitor: mon}, nil)
	var show api.ServiceShowResult
	w.Must("alice", api.OpServiceShow, api.NameParams{Name: "cache"}, &show)
	if show.Monitor.Collect.IntervalSeconds != 30 || len(show.Monitor.Alerts) != 1 {
		t.Fatalf("monitor %+v", show.Monitor)
	}

	w.CTL.Monitor.CollectPass(ctx) // not installed: down, no sample
	var al api.MonitorAlertsResult
	w.Must("alice", api.OpServiceMonitorAlerts, api.Empty{}, &al)
	if len(al.Alerts) != 1 || al.Alerts[0].Service != "cache" || al.Alerts[0].Rule.Metric != "up" {
		t.Fatalf("alerts %+v", al)
	}

	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "cache"}, nil)
	clk.Advance(5 * time.Second)
	w.CTL.Monitor.CollectPass(ctx) // not due yet
	clk.Advance(30 * time.Second)
	w.CTL.Monitor.CollectPass(ctx)
	w.Must("alice", api.OpServiceMonitorAlerts, api.Empty{}, &al)
	if len(al.Alerts) != 0 {
		t.Fatalf("alert still firing: %+v", al)
	}

	var q api.MonitorQueryResult
	w.Must("alice", api.OpServiceMonitorQuery, api.MonitorQueryParams{Name: "cache"}, &q)
	got := map[string][]float64{}
	for _, s := range q.Series {
		for _, p := range s.Points {
			got[s.Metric] = append(got[s.Metric], p.Measure)
		}
	}
	if len(q.Series) != 3 || len(got["up"]) != 2 || got["up"][0] != 0 || got["up"][1] != 1 ||
		len(got["memory"]) != 1 || got["memory"][0] <= 0 || len(got["restarts"]) != 1 {
		t.Fatalf("series %v", got)
	}
	w.Must("alice", api.OpServiceMonitorQuery, api.MonitorQueryParams{Name: "cache", Metrics: []string{"up"}, StepSeconds: 3600, Agg: "max"}, &q)
	if len(q.Series) != 1 || len(q.Series[0].Points) != 1 || q.Series[0].Points[0].Measure != 1 {
		t.Fatalf("folded %+v", q.Series)
	}
	if err := w.As("alice", api.OpServiceMonitorQuery, api.MonitorQueryParams{Name: "cache", Agg: "p99"}, nil); err == nil {
		t.Fatal("an unknown fold")
	}
}
