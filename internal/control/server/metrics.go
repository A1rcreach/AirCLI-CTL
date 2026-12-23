package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/notify"
)

// MetricsSource provides live Sentinel node telemetry snapshots for OpenMetrics /metrics.
type MetricsSource interface {
	AllLatest() map[string]api.NodeTelemetrySnapshot
}

// NotifyMetricsSource provides bounded-cardinality notification pipeline metrics.
type NotifyMetricsSource interface {
	NotifyMetrics(ctx context.Context) notify.MetricsSnapshot
}

// BackupMetricsSource provides bounded-cardinality backup scheduler metrics.
type BackupMetricsSource interface {
	BackupMetrics(ctx context.Context) backup.MetricsSnapshot
}

// NewMetricsHandler returns an HTTP handler serving OpenMetrics /metrics on a
// dedicated loopback listener. Offline/stale nodes are omitted so Prometheus
// does not scrape frozen gauges; nil metrics are skipped rather than exported as 0.
func NewMetricsHandler(src MetricsSource, notifySrc NotifyMetricsSource, backupSrc BackupMetricsSource) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if notifySrc != nil {
			writeNotifyMetrics(w, notifySrc.NotifyMetrics(r.Context()))
		}
		if backupSrc != nil {
			writeBackupMetrics(w, backupSrc.BackupMetrics(r.Context()))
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

func writeNotifyMetrics(w http.ResponseWriter, snap notify.MetricsSnapshot) {
	fmt.Fprintln(w, "# HELP airctl_notify_queue_depth Current notification delivery queue depth by state.")
	fmt.Fprintln(w, "# TYPE airctl_notify_queue_depth gauge")
	states := make([]string, 0, len(snap.QueueByState))
	for s := range snap.QueueByState {
		states = append(states, s)
	}
	sort.Strings(states)
	for _, s := range states {
		fmt.Fprintf(w, "airctl_notify_queue_depth{state=%q} %d\n", s, snap.QueueByState[s])
	}

	fmt.Fprintln(w, "# HELP airctl_notify_dead Current dead-lettered notification deliveries.")
	fmt.Fprintln(w, "# TYPE airctl_notify_dead gauge")
	fmt.Fprintf(w, "airctl_notify_dead %d\n", snap.DeadCount)

	fmt.Fprintln(w, "# HELP airctl_notify_deliveries_total Cumulative notification deliveries by channel kind and outcome.")
	fmt.Fprintln(w, "# TYPE airctl_notify_deliveries_total counter")
	delKeys := make([][2]string, 0, len(snap.Deliveries))
	for k := range snap.Deliveries {
		delKeys = append(delKeys, k)
	}
	sort.Slice(delKeys, func(i, j int) bool {
		if delKeys[i][0] != delKeys[j][0] {
			return delKeys[i][0] < delKeys[j][0]
		}
		return delKeys[i][1] < delKeys[j][1]
	})
	for _, k := range delKeys {
		fmt.Fprintf(w, "airctl_notify_deliveries_total{kind=%q,outcome=%q} %d\n", k[0], k[1], snap.Deliveries[k])
	}

	fmt.Fprintln(w, "# HELP airctl_notify_circuit_state Maximum circuit breaker state per channel kind (0=closed, 1=half_open, 2=open).")
	fmt.Fprintln(w, "# TYPE airctl_notify_circuit_state gauge")
	kinds := make([]string, 0, len(snap.CircuitState))
	for k := range snap.CircuitState {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		fmt.Fprintf(w, "airctl_notify_circuit_state{kind=%q} %d\n", k, snap.CircuitState[k])
	}

	fmt.Fprintln(w, "# HELP airctl_notify_signals_total Cumulative alert signals ingested by origin.")
	fmt.Fprintln(w, "# TYPE airctl_notify_signals_total counter")
	origins := make([]string, 0, len(snap.SignalsByOrigin))
	for o := range snap.SignalsByOrigin {
		origins = append(origins, o)
	}
	sort.Strings(origins)
	for _, o := range origins {
		fmt.Fprintf(w, "airctl_notify_signals_total{origin=%q} %d\n", o, snap.SignalsByOrigin[o])
	}

	fmt.Fprintln(w, "# HELP airctl_notify_spoke_lag_max Maximum estimated Spoke notification lag across enrolled nodes.")
	fmt.Fprintln(w, "# TYPE airctl_notify_spoke_lag_max gauge")
	fmt.Fprintf(w, "airctl_notify_spoke_lag_max %d\n", snap.SpokeLagMax)

	fmt.Fprintln(w, "# HELP airctl_notify_spoke_overflow_nodes Number of enrolled Spoke nodes currently reporting notification outbox overflow.")
	fmt.Fprintln(w, "# TYPE airctl_notify_spoke_overflow_nodes gauge")
	fmt.Fprintf(w, "airctl_notify_spoke_overflow_nodes %d\n", snap.SpokeOverflowNodes)
}

func writeBackupMetrics(w http.ResponseWriter, snap backup.MetricsSnapshot) {
	fmt.Fprintln(w, "# HELP aircreach_backup_activation Whether the backup scheduler is active (1) or dormant (0).")
	fmt.Fprintln(w, "# TYPE aircreach_backup_activation gauge")
	if !snap.Active {
		fmt.Fprintln(w, "aircreach_backup_activation 0")
		return
	}
	fmt.Fprintln(w, "aircreach_backup_activation 1")
	fmt.Fprintln(w, "# HELP aircreach_backup_enabled_policies Number of enabled backup policies on enabled targets.")
	fmt.Fprintln(w, "# TYPE aircreach_backup_enabled_policies gauge")
	fmt.Fprintf(w, "aircreach_backup_enabled_policies %d\n", snap.EnabledPolicies)
	fmt.Fprintln(w, "# HELP aircreach_backup_inflight_runs Current number of inflight backup or verify runs.")
	fmt.Fprintln(w, "# TYPE aircreach_backup_inflight_runs gauge")
	fmt.Fprintf(w, "aircreach_backup_inflight_runs %d\n", snap.InflightRuns)
	fmt.Fprintln(w, "# HELP aircreach_backup_snapshots_total Current number of alive backup snapshots.")
	fmt.Fprintln(w, "# TYPE aircreach_backup_snapshots_total gauge")
	fmt.Fprintf(w, "aircreach_backup_snapshots_total %d\n", snap.SnapshotsTotal)
	fmt.Fprintln(w, "# HELP aircreach_backup_verified_snapshots_total Current number of verified backup snapshots.")
	fmt.Fprintln(w, "# TYPE aircreach_backup_verified_snapshots_total gauge")
	fmt.Fprintf(w, "aircreach_backup_verified_snapshots_total %d\n", snap.VerifiedSnapshots)
	fmt.Fprintln(w, "# HELP aircreach_backup_failed_verify_snapshots_total Current number of snapshots in verify_failed state.")
	fmt.Fprintln(w, "# TYPE aircreach_backup_failed_verify_snapshots_total gauge")
	fmt.Fprintf(w, "aircreach_backup_failed_verify_snapshots_total %d\n", snap.FailedVerifySnapshots)
	fmt.Fprintln(w, "# HELP aircreach_backup_consecutive_failures_max Maximum consecutive failures across enabled policies.")
	fmt.Fprintln(w, "# TYPE aircreach_backup_consecutive_failures_max gauge")
	fmt.Fprintf(w, "aircreach_backup_consecutive_failures_max %d\n", snap.ConsecutiveFailuresMax)
	fmt.Fprintln(w, "# HELP aircreach_backup_retention_blocked_total Cumulative snapshots whose retention delete was blocked by object lock.")
	fmt.Fprintln(w, "# TYPE aircreach_backup_retention_blocked_total counter")
	fmt.Fprintf(w, "aircreach_backup_retention_blocked_total %d\n", snap.RetentionBlockedTotal)
	fmt.Fprintln(w, "# HELP aircreach_backup_gc_aborted_total Cumulative expired incomplete uploads aborted by backup GC.")
	fmt.Fprintln(w, "# TYPE aircreach_backup_gc_aborted_total counter")
	fmt.Fprintf(w, "aircreach_backup_gc_aborted_total %d\n", snap.GCAbortedTotal)
}
