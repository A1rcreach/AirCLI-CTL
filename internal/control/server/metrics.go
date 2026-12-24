package server

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// MetricsSource provides live Sentinel node telemetry snapshots for OpenMetrics /metrics.
type MetricsSource interface {
	AllLatest() map[string]api.NodeTelemetrySnapshot
}

// NewMetricsHandler returns an HTTP handler serving OpenMetrics /metrics on a
// dedicated loopback listener. Module collectors are injected via the L2
// port.MetricsCollector interface so the server never imports business modules.
// Offline/stale nodes are omitted so Prometheus does not scrape frozen gauges;
// nil metrics are skipped rather than exported as 0.
func NewMetricsHandler(src MetricsSource, collectors ...port.MetricsCollector) http.Handler {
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
		if src == nil {
			return
		}
		latest := src.AllLatest()
		ids := make([]string, 0, len(latest))
		for id, pt := range latest {
			if pt.Online {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)

		fmt.Fprintln(w, "# HELP airctl_node_cpu_percent Current node CPU utilization percentage.")
		fmt.Fprintln(w, "# TYPE airctl_node_cpu_percent gauge")
		fmt.Fprintln(w, "# HELP airctl_node_cpu_iowait_percent Current node CPU iowait percentage.")
		fmt.Fprintln(w, "# TYPE airctl_node_cpu_iowait_percent gauge")
		fmt.Fprintln(w, "# HELP airctl_node_cpu_steal_percent Current node CPU steal percentage.")
		fmt.Fprintln(w, "# TYPE airctl_node_cpu_steal_percent gauge")
		fmt.Fprintln(w, "# HELP airctl_node_mem_used_bytes Current node memory used in bytes.")
		fmt.Fprintln(w, "# TYPE airctl_node_mem_used_bytes gauge")
		fmt.Fprintln(w, "# HELP airctl_node_mem_total_bytes Total node memory in bytes.")
		fmt.Fprintln(w, "# TYPE airctl_node_mem_total_bytes gauge")
		fmt.Fprintln(w, "# HELP airctl_node_disk_used_bytes Current node fullest-mount disk used in bytes.")
		fmt.Fprintln(w, "# TYPE airctl_node_disk_used_bytes gauge")
		fmt.Fprintln(w, "# HELP airctl_node_disk_io_util_percent Current node peak disk I/O utilization percentage.")
		fmt.Fprintln(w, "# TYPE airctl_node_disk_io_util_percent gauge")
		fmt.Fprintln(w, "# HELP airctl_node_net_rx_bytes_total Cumulative network bytes received.")
		fmt.Fprintln(w, "# TYPE airctl_node_net_rx_bytes_total counter")
		fmt.Fprintln(w, "# HELP airctl_node_net_tx_bytes_total Cumulative network bytes transmitted.")
		fmt.Fprintln(w, "# TYPE airctl_node_net_tx_bytes_total counter")
		fmt.Fprintln(w, "# HELP airctl_node_tcp_established Current TCP established/in-use connections.")
		fmt.Fprintln(w, "# TYPE airctl_node_tcp_established gauge")
		fmt.Fprintln(w, "# HELP airctl_node_fd_used Current open file descriptors.")
		fmt.Fprintln(w, "# TYPE airctl_node_fd_used gauge")
		fmt.Fprintln(w, "# HELP airctl_node_psi_cpu_some Current CPU PSI some avg10 percentage.")
		fmt.Fprintln(w, "# TYPE airctl_node_psi_cpu_some gauge")
		fmt.Fprintln(w, "# HELP airctl_node_psi_io_some Current I/O PSI some avg10 percentage.")
		fmt.Fprintln(w, "# TYPE airctl_node_psi_io_some gauge")

		for _, id := range ids {
			pt := latest[id]
			if pt.CPUPercent != nil {
				fmt.Fprintf(w, "airctl_node_cpu_percent{node=%q} %.2f\n", id, *pt.CPUPercent)
			}
			if pt.CPUIOWaitPct != nil {
				fmt.Fprintf(w, "airctl_node_cpu_iowait_percent{node=%q} %.2f\n", id, *pt.CPUIOWaitPct)
			}
			if pt.CPUStealPct != nil {
				fmt.Fprintf(w, "airctl_node_cpu_steal_percent{node=%q} %.2f\n", id, *pt.CPUStealPct)
			}
			if pt.MemUsedBytes != nil {
				fmt.Fprintf(w, "airctl_node_mem_used_bytes{node=%q} %d\n", id, *pt.MemUsedBytes)
			}
			if pt.MemTotalBytes != nil {
				fmt.Fprintf(w, "airctl_node_mem_total_bytes{node=%q} %d\n", id, *pt.MemTotalBytes)
			}
			if pt.DiskUsedBytes != nil {
				fmt.Fprintf(w, "airctl_node_disk_used_bytes{node=%q} %d\n", id, *pt.DiskUsedBytes)
			}
			if pt.DiskIOUtilPct != nil {
				fmt.Fprintf(w, "airctl_node_disk_io_util_percent{node=%q} %.2f\n", id, *pt.DiskIOUtilPct)
			}
			if pt.NetRxTotalBytes != nil {
				fmt.Fprintf(w, "airctl_node_net_rx_bytes_total{node=%q} %d\n", id, *pt.NetRxTotalBytes)
			}
			if pt.NetTxTotalBytes != nil {
				fmt.Fprintf(w, "airctl_node_net_tx_bytes_total{node=%q} %d\n", id, *pt.NetTxTotalBytes)
			}
			if pt.TCPEstablished != nil {
				fmt.Fprintf(w, "airctl_node_tcp_established{node=%q} %d\n", id, *pt.TCPEstablished)
			}
			if pt.FDUsed != nil {
				fmt.Fprintf(w, "airctl_node_fd_used{node=%q} %d\n", id, *pt.FDUsed)
			}
			if pt.PSICPUSome != nil {
				fmt.Fprintf(w, "airctl_node_psi_cpu_some{node=%q} %.2f\n", id, *pt.PSICPUSome)
			}
			if pt.PSIIOSome != nil {
				fmt.Fprintf(w, "airctl_node_psi_io_some{node=%q} %.2f\n", id, *pt.PSIIOSome)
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
	s.serveSSE(w, r, req, func(raw json.RawMessage) ([]byte, bool) {
		if len(raw) == 0 || string(raw) == "null" {
			return []byte(": open\n\n"), true
		}
		return []byte(fmt.Sprintf("event: telemetry\ndata: %s\n\n", raw)), true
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
