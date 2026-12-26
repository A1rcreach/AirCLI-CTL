package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

func TestSSETerminalResponseEmitsDoneFrame(t *testing.T) {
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
		t.Fatalf("telemetry events = %d, want 1: %q", n, body)
	}
	if strings.Contains(body, `"node_id":""`) {
		t.Fatalf("terminal zero snapshot delivered: %q", body)
	}
	if !strings.Contains(body, "event: done\ndata: {}\n\n") {
		t.Fatalf("expected explicit event: done frame, got %q", body)
	}
}

func TestSSEMidStreamErrorEmitsErrorFrame(t *testing.T) {
	s := &Server{
		AllowedHosts: []string{"example.com"},
		NewID:        func() string { return "req-42" },
		Bearer: func(context.Context, string, string, string) (module.Caller, error) {
			return module.Caller{User: "bob", Via: "web"}, nil
		},
		Dispatch: func(_ context.Context, _ module.Caller, rid string, _ api.Request, send func(api.Response) bool) {
			frame, _ := json.Marshal(api.NodeTelemetrySnapshot{NodeID: "n1", Online: true})
			send(api.Response{RequestID: rid, OK: true, More: true, Result: frame})
			send(api.Response{
				RequestID: rid,
				OK:        false,
				Error:     api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.http.host_unavailable"), "agent gone"),
			})
		},
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/api/nodes/telemetry/stream", nil)
	req.Header.Set("Authorization", "Bearer valid")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (headers already flushed)", rec.Code)
	}
	if strings.Contains(body, "event: done") {
		t.Fatalf("must not emit done on error: %q", body)
	}
	idx := strings.Index(body, "event: error\ndata: ")
	if idx < 0 {
		t.Fatalf("expected event: error frame after mid-stream failure, got %q", body)
	}
	line := body[idx+len("event: error\ndata: "):]
	line, _, _ = strings.Cut(line, "\n")
	var payload ErrorFramePayload
	if err := json.Unmarshal([]byte(line), &payload); err != nil {
		t.Fatalf("unmarshal error frame %q: %v", line, err)
	}
	if payload.Code != api.CodeUnavailable || payload.Detail != "err.detail.http.host_unavailable" || payload.RequestID != "req-42" {
		t.Fatalf("unexpected error frame payload: %+v", payload)
	}
}

func TestSSEKeepAliveRevocationEmitsErrorFrame(t *testing.T) {
	var calls atomic.Int32
	s := &Server{
		AllowedHosts: []string{"example.com"},
		NewID:        func() string { return "req-99" },
		KeepAlive:    15 * time.Millisecond,
		Bearer: func(context.Context, string, string, string) (module.Caller, error) {
			if calls.Add(1) == 1 {
				return module.Caller{User: "bob", Via: "web"}, nil
			}
			return module.Caller{}, api.ErrorText(api.CodeDenied, api.Detail("err.detail.authz.denied"), "revoked")
		},
		Dispatch: func(ctx context.Context, _ module.Caller, rid string, _ api.Request, send func(api.Response) bool) {
			frame, _ := json.Marshal(api.NodeTelemetrySnapshot{NodeID: "n1", Online: true})
			send(api.Response{RequestID: rid, OK: true, More: true, Result: frame})
			<-ctx.Done()
		},
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/api/nodes/telemetry/stream", nil)
	req.Header.Set("Authorization", "Bearer valid")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	body := rec.Body.String()
	if !strings.Contains(body, "event: error\ndata: ") || !strings.Contains(body, string(api.CodeDenied)) {
		t.Fatalf("expected AIR-DENIED error frame on bearer revocation, got %q", body)
	}
}

func TestSSEPreOpenDecodeFailureReturnsNon200(t *testing.T) {
	s := &Server{
		AllowedHosts: []string{"example.com"},
		NewID:        func() string { return "req-bad-decode" },
		Bearer: func(context.Context, string, string, string) (module.Caller, error) {
			return module.Caller{User: "bob", Via: "web"}, nil
		},
		Dispatch: func(_ context.Context, _ module.Caller, rid string, _ api.Request, send func(api.Response) bool) {
			send(api.Response{RequestID: rid, OK: true, More: true, Result: json.RawMessage("not-valid-json")})
		},
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/api/nodes/telemetry/stream", nil)
	req.Header.Set("Authorization", "Bearer valid")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatalf("expected non-200 status on pre-open decode failure, got 200 with body %q", rec.Body.String())
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body = %q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), string(api.CodeInternal)) {
		t.Fatalf("expected AIR-INTERNAL JSON error body, got %q", rec.Body.String())
	}
}

func TestSSEPreOpenEncodeFailureReturnsNon200(t *testing.T) {
	s := &Server{
		AllowedHosts: []string{"example.com"},
		NewID:        func() string { return "req-bad-encode" },
		Bearer: func(context.Context, string, string, string) (module.Caller, error) {
			return module.Caller{User: "bob", Via: "web"}, nil
		},
		Dispatch: func(_ context.Context, _ module.Caller, rid string, _ api.Request, send func(api.Response) bool) {
			send(api.Response{RequestID: rid, OK: true, More: true, Result: json.RawMessage("{}")})
		},
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/api/test-sse", nil)
	req.Header.Set("Authorization", "Bearer valid")
	rec := httptest.NewRecorder()
	serveSSE(s, rec, req, api.Request{Op: "test.sse"}, func(json.RawMessage) ([]Frame[any], bool) {
		return []Frame[any]{{Kind: FrameKind("invalid")}}, true
	})
	if rec.Code == http.StatusOK {
		t.Fatalf("expected non-200 status on pre-open encode failure, got 200 with body %q", rec.Body.String())
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body = %q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), string(api.CodeInternal)) {
		t.Fatalf("expected AIR-INTERNAL JSON error body, got %q", rec.Body.String())
	}
}
