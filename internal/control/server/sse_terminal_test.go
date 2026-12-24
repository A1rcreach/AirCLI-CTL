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
)

// A stream's terminal response (ok, more:false) ends the SSE stream by
// closing it; it is not delivered as an event. node.telemetry.stream ends
// with a zero snapshot, which the console would otherwise take as a
// snapshot of node "".
func TestSSETerminalResponseIsNotAnEvent(t *testing.T) {
	s := &Server{
		AllowedHosts: []string{"example.com"},
		NewID:        func() string { return "req-1" },
		Bearer: func(context.Context, string, string, string) (module.Caller, error) {
			return module.Caller{User: "bob", Via: "web"}, nil
		},
		Dispatch: func(_ context.Context, _ module.Caller, rid string, _ api.Request, send func(api.Response) bool) {
			frame, _ := json.Marshal(api.NodeTelemetrySnapshot{NodeID: "n1", Online: true})
			send(api.Response{RequestID: rid, OK: true, More: true, Result: frame})
			end, _ := json.Marshal(api.NodeTelemetrySnapshot{})
			send(api.Response{RequestID: rid, OK: true, Result: end})
		},
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/api/nodes/telemetry/stream", nil)
	req.Header.Set("Authorization", "Bearer valid")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	body := rec.Body.String()
	if n := strings.Count(body, "event: telemetry"); n != 1 {
		t.Fatalf("telemetry events = %d, want 1 (only the emitted frame): %q", n, body)
	}
	if strings.Contains(body, "node_id\":\"\"") {
		t.Fatalf("terminal zero snapshot delivered: %q", body)
	}
}
