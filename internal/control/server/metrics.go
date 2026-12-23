package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
)

// MetricsSource provides live Sentinel node telemetry snapshots for OpenMetrics /metrics.
type MetricsSource interface {
	AllLatest() map[string]api.NodeTelemetrySnapshot
}

// NewMetricsHandler returns an HTTP handler serving OpenMetrics /metrics on a
// dedicated loopback listener. Offline/stale nodes are omitted so Prometheus
// does not scrape frozen gauges; nil metrics are skipped rather than exported as 0.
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
// control-plane dispatcher (OpNodeTelemetryStream), enforcing air-kit/go/authz
// authorization, per-node scoping, FieldSet cropping, and live revocation.
func (s *Server) telemetryStreamRoute(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/api/nodes/telemetry/stream" {
		return false
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	token, via := credential(r)
	caller, ok := s.caller(w, r)
	if !ok {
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

	ctx, cancel := context.WithCancel(r.Context())
	rc := http.NewResponseController(w)
	var mu sync.Mutex
	open := false
	write := func(b []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		if _, err := w.Write(b); err != nil {
			return false
		}
		return rc.Flush() == nil
	}

	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	every := s.KeepAlive
	if every <= 0 {
		every = DefaultKeepAlive
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := s.Bearer(ctx, token, did.CTLService, via); err != nil {
					cancel()
					return
				}
				mu.Lock()
				started := open
				mu.Unlock()
				if started && !write([]byte(": keep-alive\n\n")) {
					cancel()
					return
				}
			}
		}
	}()

	var refused *api.Error
	var rid string
	s.Dispatch(ctx, caller, s.NewID(), req, func(resp api.Response) bool {
		if resp.Error != nil {
			mu.Lock()
			if !open {
				refused, rid = resp.Error, resp.RequestID
			}
			mu.Unlock()
			return false
		}
		mu.Lock()
		if !open {
			_ = rc.SetWriteDeadline(time.Time{})
			h := w.Header()
			h.Set("Content-Type", "text/event-stream")
			h.Set("X-Accel-Buffering", "no")
			w.WriteHeader(http.StatusOK)
			open = true
		}
		mu.Unlock()
		if len(resp.Result) == 0 || string(resp.Result) == "null" {
			return write([]byte(": open\n\n"))
		}
		return write([]byte(fmt.Sprintf("event: telemetry\ndata: %s\n\n", resp.Result)))
	})
	cancel()
	wg.Wait()
	if refused != nil {
		var err error = refused
		if rid != "" {
			err = fmt.Errorf("%w (request %s)", refused, rid)
		}
		status, code, msg, id := mapError(err)
		s.fail(w, r, status, code, msg, id)
	}
	return true
}
