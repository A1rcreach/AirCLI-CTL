package server

import (
	"fmt"
	"net/http"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/telemetry"
)

// MetricsSource provides live node telemetry and tunnel counts for /metrics.
type MetricsSource interface {
	AllLatest() map[string]telemetry.Sample
}

func (s *Server) metricsRoute(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/metrics" || r.Method != http.MethodGet {
		return false
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if s.Metrics == nil {
		return true
	}
	latest := s.Metrics.AllLatest()
	ids := make([]string, 0, len(latest))
	for id := range latest {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	fmt.Fprintln(w, "# TYPE airctl_node_cpu_percent gauge")
	fmt.Fprintln(w, "# TYPE airctl_node_mem_used_bytes gauge")
	fmt.Fprintln(w, "# TYPE airctl_node_mem_total_bytes gauge")
	fmt.Fprintln(w, "# TYPE airctl_node_disk_used_bytes gauge")
	fmt.Fprintln(w, "# TYPE airctl_node_net_rx_bytes_total counter")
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
	return true
}
