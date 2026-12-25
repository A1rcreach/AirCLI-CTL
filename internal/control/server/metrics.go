package server

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// NewMetricsHandler returns an HTTP handler serving OpenMetrics /metrics on a
// dedicated loopback listener. Every exporter, including Sentinel node gauges,
// is injected solely via port.MetricsCollector so the server never imports
// business modules and never special-cases a MetricsSource. Each collector
// emits complete families; writeMetricFamilies keeps HELP/TYPE with samples.
func NewMetricsHandler(collectors ...port.MetricsCollector) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		for _, c := range collectors {
			if c != nil {
				writeMetricFamilies(w, c.CollectMetrics(r.Context()))
			}
		}
	})
	return mux
}

// telemetryStreamRoute serves GET /api/nodes/telemetry/stream through the
// control-plane dispatcher (OpNodeTelemetryStream) via the shared serveSSE engine.
func (s *Server) telemetryStreamRoute(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/nodes/telemetry/stream" {
		return false
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	nodeID := r.URL.Query().Get("node")
	params, _ := json.Marshal(api.NodeTelemetryStreamParams{NodeID: nodeID})
	req := api.Request{
		ID:       "1",
		Op:       api.OpNodeTelemetryStream,
		Params:   params,
		Contract: r.URL.Query().Get("contract"),
		NodeID:   nodeID,
	}
	serveSSE[json.RawMessage](s, w, r, req, func(raw json.RawMessage) ([]Frame[json.RawMessage], bool) {
		if len(raw) == 0 || string(raw) == "null" {
			return nil, true
		}
		f := DataFrame(raw)
		f.Event = "telemetry"
		return []Frame[json.RawMessage]{f}, true
	})
	return true
}

func writeMetricFamilies(w io.Writer, fams []port.MetricFamily) {
	for _, f := range fams {
		fmt.Fprintf(w, "# HELP %s %s\n", f.Name, f.Help)
		fmt.Fprintf(w, "# TYPE %s %s\n", f.Name, f.Kind)
		for _, s := range f.Samples {
			if len(s.Labels) == 0 {
				fmt.Fprintf(w, "%s %s\n", f.Name, formatMetricValue(s.Value))
				continue
			}
			var lb strings.Builder
			lb.WriteByte('{')
			for i, l := range s.Labels {
				if i > 0 {
					lb.WriteByte(',')
				}
				fmt.Fprintf(&lb, "%s=%q", l.Name, l.Value)
			}
			lb.WriteByte('}')
			fmt.Fprintf(w, "%s%s %s\n", f.Name, lb.String(), formatMetricValue(s.Value))
		}
	}
}

func formatMetricValue(v float64) string {
	if !math.IsNaN(v) && !math.IsInf(v, 0) && v == math.Trunc(v) && v >= math.MinInt64 && v <= math.MaxInt64 {
		return strconv.FormatInt(int64(v), 10)
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}
