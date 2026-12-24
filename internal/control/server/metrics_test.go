package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

type stubCollector struct{ fams []port.MetricFamily }

func (s stubCollector) CollectMetrics(context.Context) []port.MetricFamily { return s.fams }

func TestNewMetricsHandlerBackupDormantVsActive(t *testing.T) {
	hDormant := NewMetricsHandler(stubCollector{fams: []port.MetricFamily{
		{Name: "aircreach_backup_activation", Help: "Whether the backup scheduler is active (1) or dormant (0).", Kind: port.MetricGauge, Samples: []port.MetricSample{{Value: 0}}},
	}})
	rec := httptest.NewRecorder()
	hDormant.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "aircreach_backup_activation 0") {
		t.Fatalf("missing dormant activation metric:\n%s", body)
	}
	if strings.Contains(body, "aircreach_backup_failed_verify") || strings.Contains(body, "aircreach_backup_snapshots_total") {
		t.Fatalf("dormant must not export failure/snapshot metrics:\n%s", body)
	}

	hActive := NewMetricsHandler(stubCollector{fams: []port.MetricFamily{
		{Name: "aircreach_backup_activation", Help: "Whether the backup scheduler is active (1) or dormant (0).", Kind: port.MetricGauge, Samples: []port.MetricSample{{Value: 1}}},
		{Name: "aircreach_backup_enabled_policies", Help: "Number of enabled backup policies on enabled targets.", Kind: port.MetricGauge, Samples: []port.MetricSample{{Value: 2}}},
		{Name: "aircreach_backup_snapshots_total", Help: "Current number of alive backup snapshots.", Kind: port.MetricGauge, Samples: []port.MetricSample{{Value: 5}}},
		{Name: "aircreach_backup_verified_snapshots_total", Help: "Current number of verified backup snapshots.", Kind: port.MetricGauge, Samples: []port.MetricSample{{Value: 4}}},
		{Name: "aircreach_backup_retention_blocked_total", Help: "Cumulative snapshots whose retention delete was blocked by object lock.", Kind: port.MetricCounter, Samples: []port.MetricSample{{Value: 1}}},
		{Name: "aircreach_backup_gc_aborted_total", Help: "Cumulative expired incomplete uploads aborted by backup GC.", Kind: port.MetricCounter, Samples: []port.MetricSample{{Value: 3}}},
	}})
	rec2 := httptest.NewRecorder()
	hActive.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body2 := rec2.Body.String()
	for _, want := range []string{
		"aircreach_backup_activation 1",
		"aircreach_backup_enabled_policies 2",
		"aircreach_backup_snapshots_total 5",
		"aircreach_backup_verified_snapshots_total 4",
		"aircreach_backup_retention_blocked_total 1",
		"aircreach_backup_gc_aborted_total 3",
	} {
		if !strings.Contains(body2, want) {
			t.Fatalf("missing %q in active metrics:\n%s", want, body2)
		}
	}
}

func TestNewMetricsHandlerGroupsFamilies(t *testing.T) {
	sampleCPU := "airctl_node_cpu_percent{node=\"online-node\"} 42.5"
	h := NewMetricsHandler(stubCollector{fams: []port.MetricFamily{
		{
			Name: "airctl_node_cpu_percent",
			Help: "Current node CPU utilization percentage.",
			Kind: port.MetricGauge,
			Samples: []port.MetricSample{
				{Labels: []port.MetricLabel{{Name: "node", Value: "online-node"}}, Value: 42.5},
			},
		},
		{
			Name: "airctl_node_tcp_established",
			Help: "Current TCP established/in-use connections.",
			Kind: port.MetricGauge,
			Samples: []port.MetricSample{
				{Labels: []port.MetricLabel{{Name: "node", Value: "online-node"}}, Value: 17},
			},
		},
	}})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()

	cpuHelp := strings.Index(body, "# HELP airctl_node_cpu_percent")
	cpuType := strings.Index(body, "# TYPE airctl_node_cpu_percent gauge")
	cpuSample := strings.Index(body, sampleCPU)
	tcpHelp := strings.Index(body, "# HELP airctl_node_tcp_established")
	if cpuHelp < 0 || cpuType < 0 || cpuSample < 0 || tcpHelp < 0 {
		t.Fatalf("missing family markers:\n%s", body)
	}
	if !(cpuHelp < cpuType && cpuType < cpuSample && cpuSample < tcpHelp) {
		t.Fatalf("HELP/TYPE/samples not grouped per family:\n%s", body)
	}
	if strings.Contains(body, "offline-node") {
		t.Fatalf("collector must not invent offline samples:\n%s", body)
	}
}

func TestTelemetryStreamRouteEnforcesDispatcherAuthz(t *testing.T) {
	var dispatchedOp api.Op
	var dispatchedNode string
	s := &Server{
		AllowedHosts: []string{"example.com"},
		NewID:        func() string { return "req-1" },
		Bearer: func(_ context.Context, tok string, _ string, _ string) (module.Caller, error) {
			if tok == "valid" {
				return module.Caller{User: "bob", Via: "web"}, nil
			}
			return module.Caller{}, api.ErrorText(api.CodeDenied, api.Detail("err.detail.http.not_signed_in"), "denied")
		},
		Dispatch: func(_ context.Context, _ module.Caller, rid string, req api.Request, send func(api.Response) bool) {
			dispatchedOp = req.Op
			dispatchedNode = req.NodeID
			send(api.Response{
				RequestID: rid,
				Error:     api.ErrorText(api.CodeDenied, api.Detail("err.detail.authz.denied"), "forbidden"),
			})
		},
	}

	req1 := httptest.NewRequest(http.MethodGet, "http://example.com/api/nodes/telemetry/stream", nil)
	rec1 := httptest.NewRecorder()
	s.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rec1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://example.com/api/nodes/telemetry/stream?node=n1", nil)
	req2.Header.Set("Authorization", "Bearer valid")
	rec2 := httptest.NewRecorder()
	s.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 denied, got %d body=%s", rec2.Code, rec2.Body.String())
	}
	if dispatchedOp != api.OpNodeTelemetryStream || dispatchedNode != "n1" {
		t.Fatalf("expected OpNodeTelemetryStream node=n1, got op=%s node=%s", dispatchedOp, dispatchedNode)
	}

	s.Dispatch = func(_ context.Context, _ module.Caller, rid string, _ api.Request, send func(api.Response) bool) {
		raw, _ := json.Marshal(map[string]any{"node_id": "n1", "ts": 123, "online": true, "cpu_percent": 12.5})
		send(api.Response{RequestID: rid, More: true, Result: raw})
	}
	req3 := httptest.NewRequest(http.MethodGet, "http://example.com/api/nodes/telemetry/stream?node=n1", nil)
	req3.Header.Set("Authorization", "Bearer valid")
	rec3 := httptest.NewRecorder()
	s.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK || !strings.HasPrefix(rec3.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected 200 text/event-stream, got %d ct=%s", rec3.Code, rec3.Header().Get("Content-Type"))
	}
	wantFrame := "event: telemetry" + "\n" + "data: "
	if !strings.Contains(rec3.Body.String(), wantFrame) {
		t.Fatalf("expected telemetry SSE frame, got %q", rec3.Body.String())
	}
}
