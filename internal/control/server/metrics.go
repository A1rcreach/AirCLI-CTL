package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/telemetry"
)

// MetricsSource provides live node telemetry and subscriptions for /metrics and SSE.
type MetricsSource interface {
	AllLatest() map[string]telemetry.Sample
	Subscribe() (<-chan telemetry.Sample, func())
}

// NewMetricsHandler returns an HTTP handler serving OpenMetrics /metrics on a
// dedicated loopback listener.
func NewMetricsHandler(src MetricsSource) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if src == nil {
			return
		}
		latest := src.AllLatest()
		ids := make([]string, 0, len(latest))
		for id := range latest {
			ids = append(ids, id)
		}
		sort.Strings(ids)

		fmt.Fprintln(w, "# HELP airctl_node_cpu_percent Current node CPU utilization percentage.")
		fmt.Fprintln(w, "# TYPE airctl_node_cpu_percent gauge")
		fmt.Fprintln(w, "# HELP airctl_node_mem_used_bytes Current node memory used in bytes.")
		fmt.Fprintln(w, "# TYPE airctl_node_mem_used_bytes gauge")
		fmt.Fprintln(w, "# HELP airctl_node_mem_total_bytes Total node memory in bytes.")
		fmt.Fprintln(w, "# TYPE airctl_node_mem_total_bytes gauge")
		fmt.Fprintln(w, "# HELP airctl_node_disk_used_bytes Current node disk used in bytes.")
		fmt.Fprintln(w, "# TYPE airctl_node_disk_used_bytes gauge")
		fmt.Fprintln(w, "# HELP airctl_node_net_rx_bytes_total Cumulative network bytes received.")
		fmt.Fprintln(w, "# TYPE airctl_node_net_rx_bytes_total counter")
		fmt.Fprintln(w, "# HELP airctl_node_net_tx_bytes_total Cumulative network bytes transmitted.")
		fmt.Fprintln(w, "# TYPE airctl_node_net_tx_bytes_total counter")
		for _, id := range ids {
			pt := latest[id]
			fmt.Fprintf(w, "airctl_node_cpu_percent{node=%q} %.2f\n", id, pt.CPUPercent)
			fmt.Fprintf(w, "airctl_node_mem_used_bytes{node=%q} %d\n", id, pt.MemUsedBytes)
			fmt.Fprintf(w, "airctl_node_mem_total_bytes{node=%q} %d\n", id, pt.MemTotalBytes)
			fmt.Fprintf(w, "airctl_node_disk_used_bytes{node=%q} %d\n", id, pt.DiskUsedBytes)
			fmt.Fprintf(w, "airctl_node_net_rx_bytes_total{node=%q} %d\n", id, pt.NetRxTotalBytes)
			fmt.Fprintf(w, "airctl_node_net_tx_bytes_total{node=%q} %d\n", id, pt.NetTxTotalBytes)
		}
	})
	return mux
}

func (s *Server) telemetryStreamRoute(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/nodes/telemetry/stream" {
		return false
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	if _, ok := s.caller(w, r); !ok {
		return true
	}
	if s.Metrics == nil {
		http.Error(w, "telemetry unavailable", http.StatusServiceUnavailable)
		return true
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return true
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, unsub := s.Metrics.Subscribe()
	defer unsub()

	for {
		select {
		case <-r.Context().Done():
			return true
		case sample, open := <-ch:
			if !open {
				return true
			}
			b, err := json.Marshal(sample)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "event: telemetry\ndata: %s\n\n", b)
			flusher.Flush()
		}
	}
}
