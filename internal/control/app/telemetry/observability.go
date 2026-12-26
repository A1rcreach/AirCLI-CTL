package telemetry

import (
	"context"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

var _ port.MetricsCollector = (*Hub)(nil)

// CollectMetrics implements port.MetricsCollector for Sentinel node telemetry.
// Offline/stale nodes are omitted so Prometheus does not scrape frozen gauges;
// nil fields are skipped rather than exported as 0. Families are emitted one
// at a time so OpenMetrics HELP/TYPE headers sit with their samples.
func (h *Hub) CollectMetrics(_ context.Context) []port.MetricFamily {
	latest := h.AllLatest()
	ids := make([]string, 0, len(latest))
	for id, pt := range latest {
		if pt.Online {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)

	type def struct {
		name string
		help string
		kind port.MetricKind
		get  func(api.NodeTelemetrySnapshot) (float64, bool)
	}
	defs := []def{
		{
			name: "airctl_node_cpu_percent",
			help: "Current node CPU utilization percentage.",
			kind: port.MetricGauge,
			get: func(pt api.NodeTelemetrySnapshot) (float64, bool) {
				if pt.CPUPercent == nil {
					return 0, false
				}
				return *pt.CPUPercent, true
			},
		},
		{
			name: "airctl_node_cpu_iowait_percent",
			help: "Current node CPU iowait percentage.",
			kind: port.MetricGauge,
			get: func(pt api.NodeTelemetrySnapshot) (float64, bool) {
				if pt.CPUIOWaitPct == nil {
					return 0, false
				}
				return *pt.CPUIOWaitPct, true
			},
		},
		{
			name: "airctl_node_cpu_steal_percent",
			help: "Current node CPU steal percentage.",
			kind: port.MetricGauge,
			get: func(pt api.NodeTelemetrySnapshot) (float64, bool) {
				if pt.CPUStealPct == nil {
					return 0, false
				}
				return *pt.CPUStealPct, true
			},
		},
		{
			name: "airctl_node_mem_used_bytes",
			help: "Current node memory used in bytes.",
			kind: port.MetricGauge,
			get: func(pt api.NodeTelemetrySnapshot) (float64, bool) {
				if pt.MemUsedBytes == nil {
					return 0, false
				}
				return float64(*pt.MemUsedBytes), true
			},
		},
		{
			name: "airctl_node_mem_total_bytes",
			help: "Total node memory in bytes.",
			kind: port.MetricGauge,
			get: func(pt api.NodeTelemetrySnapshot) (float64, bool) {
				if pt.MemTotalBytes == nil {
					return 0, false
				}
				return float64(*pt.MemTotalBytes), true
			},
		},
		{
			name: "airctl_node_disk_used_bytes",
			help: "Current node fullest-mount disk used in bytes.",
			kind: port.MetricGauge,
			get: func(pt api.NodeTelemetrySnapshot) (float64, bool) {
				if pt.DiskUsedBytes == nil {
					return 0, false
				}
				return float64(*pt.DiskUsedBytes), true
			},
		},
		{
			name: "airctl_node_disk_io_util_percent",
			help: "Current node peak disk I/O utilization percentage.",
			kind: port.MetricGauge,
			get: func(pt api.NodeTelemetrySnapshot) (float64, bool) {
				if pt.DiskIOUtilPct == nil {
					return 0, false
				}
				return *pt.DiskIOUtilPct, true
			},
		},
		{
			name: "airctl_node_net_rx_bytes_total",
			help: "Cumulative network bytes received.",
			kind: port.MetricCounter,
			get: func(pt api.NodeTelemetrySnapshot) (float64, bool) {
				if pt.NetRxTotalBytes == nil {
					return 0, false
				}
				return float64(*pt.NetRxTotalBytes), true
			},
		},
		{
			name: "airctl_node_net_tx_bytes_total",
			help: "Cumulative network bytes transmitted.",
			kind: port.MetricCounter,
			get: func(pt api.NodeTelemetrySnapshot) (float64, bool) {
				if pt.NetTxTotalBytes == nil {
					return 0, false
				}
				return float64(*pt.NetTxTotalBytes), true
			},
		},
		{
			name: "airctl_node_tcp_established",
			help: "Current TCP established/in-use connections.",
			kind: port.MetricGauge,
			get: func(pt api.NodeTelemetrySnapshot) (float64, bool) {
				if pt.TCPEstablished == nil {
					return 0, false
				}
				return float64(*pt.TCPEstablished), true
			},
		},
		{
			name: "airctl_node_fd_used",
			help: "Current open file descriptors.",
			kind: port.MetricGauge,
			get: func(pt api.NodeTelemetrySnapshot) (float64, bool) {
				if pt.FDUsed == nil {
					return 0, false
				}
				return float64(*pt.FDUsed), true
			},
		},
		{
			name: "airctl_node_psi_cpu_some",
			help: "Current CPU PSI some avg10 percentage.",
			kind: port.MetricGauge,
			get: func(pt api.NodeTelemetrySnapshot) (float64, bool) {
				if pt.PSICPUSome == nil {
					return 0, false
				}
				return *pt.PSICPUSome, true
			},
		},
		{
			name: "airctl_node_psi_io_some",
			help: "Current I/O PSI some avg10 percentage.",
			kind: port.MetricGauge,
			get: func(pt api.NodeTelemetrySnapshot) (float64, bool) {
				if pt.PSIIOSome == nil {
					return 0, false
				}
				return *pt.PSIIOSome, true
			},
		},
	}

	out := make([]port.MetricFamily, 0, len(defs))
	for _, d := range defs {
		samples := make([]port.MetricSample, 0, len(ids))
		for _, id := range ids {
			v, ok := d.get(latest[id])
			if !ok {
				continue
			}
			samples = append(samples, port.MetricSample{
				Labels: []port.MetricLabel{{Name: "node", Value: id}},
				Value:  v,
			})
		}
		if len(samples) == 0 {
			continue
		}
		out = append(out, port.MetricFamily{
			Name:    d.name,
			Help:    d.help,
			Kind:    d.kind,
			Samples: samples,
		})
	}
	return out
}
