package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

type stubMetricsSource struct {
	data map[string]api.NodeTelemetrySnapshot
}

func (s stubMetricsSource) AllLatest() map[string]api.NodeTelemetrySnapshot { return s.data }

type stubBackupMetricsSource struct{ snap backup.MetricsSnapshot }

func (s stubBackupMetricsSource) BackupMetrics(context.Context) backup.MetricsSnapshot { return s.snap }

func TestNewMetricsHandlerBackupDormantVsActive(t *testing.T) {
	hDormant := NewMetricsHandler(nil, nil, stubBackupMetricsSource{snap: backup.MetricsSnapshot{Active: false}})
	rec := httptest.NewRecorder()
	hDormant.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "aircreach_backup_activation 0") {
		t.Fatalf("missing dormant activation metric:\n%s", body)
	}
	if strings.Contains(body, "aircreach_backup_failed_verify") || strings.Contains(body, "aircreach_backup_snapshots_total") {
		t.Fatalf("dormant must not export failure/snapshot metrics:\n%s", body)
	}

	hActive := NewMetricsHandler(nil, nil, stubBackupMetricsSource{snap: backup.MetricsSnapshot{
		Active: true, EnabledPolicies: 2, SnapshotsTotal: 5, VerifiedSnapshots: 4, RetentionBlockedTotal: 1, GCAbortedTotal: 3,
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

func TestNewMetricsHandlerSkipsOfflineAndNil(t *testing.T) {
	cpu := 42.5
	iowait := 3.25
	tcp := uint64(17)
	h := NewMetricsHandler(stubMetricsSource{data: map[string]api.NodeTelemetrySnapshot{
		"online-node": {
			NodeID:         "online-node",
			Online:         true,
			CPUPercent:     &cpu,
			CPUIOWaitPct:   &iowait,
			TCPEstablished: &tcp,
		},
		"offline-node": {
			NodeID:     "offline-node",
			Online:     false,
			CPUPercent: &cpu,
		},
	}}, nil, nil)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "airctl_node_cpu_percent{node=\"online-node\"} 42.50") {
		t.Fatalf("missing online cpu metric:\n%s", body)
	}
	if !strings.Contains(body, "airctl_node_cpu_iowait_percent{node=\"online-node\"} 3.25") {
		t.Fatalf("missing online iowait metric:\n%s", body)
	}
	if !strings.Contains(body, "airctl_node_tcp_established{node=\"online-node\"} 17") {
		t.Fatalf("missing online tcp metric:\n%s", body)
	}
	if strings.Contains(body, "offline-node") {
		t.Fatalf("offline node must not be exported:\n%s", body)
	}
	if strings.Contains(body, "airctl_node_psi_cpu_some{") {
		t.Fatalf("nil psi metric must not be exported as 0:\n%s", body)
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

	// 1. Unauthenticated -> 401
	req1 := httptest.NewRequest(http.MethodGet, "http://example.com/api/nodes/telemetry/stream", nil)
	rec1 := httptest.NewRecorder()
	s.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rec1.Code)
	}

	// 2. Authenticated but denied by dispatcher -> 403 JSON before SSE opens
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

	// 3. Authorized -> opens SSE and streams cropped JSON frame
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
	if !strings.Contains(rec3.Body.String(), "event: telemetry\ndata: ") {
		t.Fatalf("expected telemetry SSE frame, got %q", rec3.Body.String())
	}
}
