package api

import (
	"encoding/json"
	"slices"
)

// Sentinel host telemetry and monthly traffic operations.
const (
	OpNodeTelemetryLatest  Op = "node.telemetry.latest"
	OpNodeTelemetrySeries  Op = "node.telemetry.series"
	OpNodeTelemetryTraffic Op = "node.telemetry.traffic"
	OpNodeTelemetryStream  Op = "node.telemetry.stream"
	OpNodeTelemetryTop     Op = "node.telemetry.top"
	// Host-agent internal telemetry operations (airctld only).
	OpStateHostTelemetry Op = "state.host.telemetry"
	OpStateHostTop       Op = "state.host.top"
)

// StateHostTelemetryParams configures the host agent's live metrics stream.
type StateHostTelemetryParams struct {
	IntervalMs int `json:"interval_ms,omitempty"`
}

// StateHostTopParams requests an on-demand Top N snapshot from the host agent.
type StateHostTopParams struct {
	Limit int `json:"limit,omitempty"`
}

// NodeTelemetryFast is the shared P0 high-frequency frame payload.
type NodeTelemetryFast struct {
	CPUPercent        *float64 `json:"cpu_percent,omitempty"`
	CPUUserPct        *float64 `json:"cpu_user_pct,omitempty"`
	CPUSystemPct      *float64 `json:"cpu_system_pct,omitempty"`
	CPUIOWaitPct      *float64 `json:"cpu_iowait_pct,omitempty"`
	CPUStealPct       *float64 `json:"cpu_steal_pct,omitempty"`
	CPUIRQPct         *float64 `json:"cpu_irq_pct,omitempty"`
	Load1             *float64 `json:"load1,omitempty"`
	Load5             *float64 `json:"load5,omitempty"`
	Load15            *float64 `json:"load15,omitempty"`
	MemUsedBytes      *uint64  `json:"mem_used_bytes,omitempty"`
	MemTotalBytes     *uint64  `json:"mem_total_bytes,omitempty"`
	MemAvailableBytes *uint64  `json:"mem_available_bytes,omitempty"`
	MemCachedBytes    *uint64  `json:"mem_cached_bytes,omitempty"`
	MemBuffersBytes   *uint64  `json:"mem_buffers_bytes,omitempty"`
	SwapUsedBytes     *uint64  `json:"swap_used_bytes,omitempty"`
	SwapTotalBytes    *uint64  `json:"swap_total_bytes,omitempty"`
	NetRxBytesPerSec  *float64 `json:"net_rx_bps,omitempty"`
	NetTxBytesPerSec  *float64 `json:"net_tx_bps,omitempty"`
	NetRxTotalBytes   *uint64  `json:"net_rx_total_bytes,omitempty"`
	NetTxTotalBytes   *uint64  `json:"net_tx_total_bytes,omitempty"`
	UptimeSec         *int64   `json:"uptime_sec,omitempty"`
}

// NodeTelemetrySlow is the shared P1 medium-frequency frame payload.
type NodeTelemetrySlow struct {
	DiskUsedBytes    *uint64              `json:"disk_used_bytes,omitempty"`
	DiskTotalBytes   *uint64              `json:"disk_total_bytes,omitempty"`
	DiskMount        string               `json:"disk_mount,omitempty"`
	DiskInodeUsedPct *float64             `json:"disk_inode_used_pct,omitempty"`
	Mounts           []NodeTelemetryMount `json:"mounts,omitempty"`
	DiskReadBps      *float64             `json:"disk_read_bps,omitempty"`
	DiskWriteBps     *float64             `json:"disk_write_bps,omitempty"`
	DiskReadIOPS     *float64             `json:"disk_read_iops,omitempty"`
	DiskWriteIOPS    *float64             `json:"disk_write_iops,omitempty"`
	DiskIOUtilPct    *float64             `json:"disk_io_util_pct,omitempty"`
	NICs             []NodeTelemetryNIC   `json:"nics,omitempty"`
	TCPConn          *uint64              `json:"tcp_conn,omitempty"`
	UDPConn          *uint64              `json:"udp_conn,omitempty"`
	TCPEstablished   *uint64              `json:"tcp_established,omitempty"`
	FDUsed           *uint64              `json:"fd_used,omitempty"`
	FDMax            *uint64              `json:"fd_max,omitempty"`
	ProcessCount     *uint64              `json:"process_count,omitempty"`
	ThreadCount      *uint64              `json:"thread_count,omitempty"`
	PSICPUSome       *float64             `json:"psi_cpu_some,omitempty"`
	PSIMemSome       *float64             `json:"psi_mem_some,omitempty"`
	PSIIOSome        *float64             `json:"psi_io_some,omitempty"`
	ClockSynced      *bool                `json:"clock_synced,omitempty"`
}

// TelemetryCoreFields and TelemetryDetailFields are the single source of truth
// for field-level projection on node.telemetry.latest / node.telemetry.stream.
var (
	TelemetryCoreFields = []string{
		"node_id", "ts", "online",
		"cpu_percent", "cpu_user_pct", "cpu_system_pct", "cpu_iowait_pct", "cpu_steal_pct", "cpu_irq_pct",
		"load1", "load5", "load15",
		"mem_used_bytes", "mem_total_bytes", "mem_available_bytes", "mem_cached_bytes", "mem_buffers_bytes",
		"swap_used_bytes", "swap_total_bytes",
		"disk_used_bytes", "disk_total_bytes", "disk_mount", "disk_inode_used_pct",
		"net_rx_bps", "net_tx_bps", "net_rx_total_bytes", "net_tx_total_bytes",
		"uptime_sec", "static",
	}
	TelemetryDetailFields = []string{
		"mounts", "nics",
		"disk_read_bps", "disk_write_bps", "disk_read_iops", "disk_write_iops", "disk_io_util_pct",
		"tcp_conn", "udp_conn", "tcp_established",
		"fd_used", "fd_max", "process_count", "thread_count",
		"psi_cpu_some", "psi_mem_some", "psi_io_some", "clock_synced", "capabilities",
	}
	TelemetryAllFields = append(slices.Clone(TelemetryCoreFields), TelemetryDetailFields...)
)

// HostMetricsEnvelope is the unified wire frame pushed by Sentinel agents on both
// local in-process and remote Spoke tunnel lanes.
type HostMetricsEnvelope struct {
	NodeID string          `json:"node_id,omitempty"`
	Kind   string          `json:"kind"`
	Seq    uint64          `json:"seq"`
	TS     int64           `json:"ts"`
	Data   json.RawMessage `json:"data"`
}

// NodeTelemetryStatic holds slowly-changing host hardware and OS specifications.
type NodeTelemetryStatic struct {
	CPUModel      string `json:"cpu_model,omitempty"`
	LogicalCores  int    `json:"logical_cores,omitempty"`
	PhysicalCores int    `json:"physical_cores,omitempty"`
	Arch          string `json:"arch,omitempty"`
	Kernel        string `json:"kernel,omitempty"`
	OS            string `json:"os,omitempty"`
	BootTimeUnix  int64  `json:"boot_time_unix,omitempty"`
}

// NodeTelemetryMount holds capacity and inode metrics for one local mountpoint.
type NodeTelemetryMount struct {
	Mount        string   `json:"mount"`
	FS           string   `json:"fs"`
	UsedBytes    uint64   `json:"used_bytes"`
	TotalBytes   uint64   `json:"total_bytes"`
	InodeUsedPct *float64 `json:"inode_used_pct,omitempty"`
}

// NodeTelemetryNIC holds per-interface throughput and error/drop counters.
type NodeTelemetryNIC struct {
	Name   string   `json:"name"`
	RxBps  *float64 `json:"rx_bps,omitempty"`
	TxBps  *float64 `json:"tx_bps,omitempty"`
	RxErrs uint64   `json:"rx_errs"`
	TxErrs uint64   `json:"tx_errs"`
	RxDrop uint64   `json:"rx_drop"`
	TxDrop uint64   `json:"tx_drop"`
}

// NodeTelemetrySnapshot is the merged real-time Sentinel view of one host.
// Pointer fields distinguish missing/unbaselined readings (null/omitted) from 0.
type NodeTelemetrySnapshot struct {
	NodeID        string `json:"node_id"`
	TimestampUnix int64  `json:"ts"`
	Online        bool   `json:"online"`

	// Core (P0 + summary) fields
	CPUPercent        *float64             `json:"cpu_percent,omitempty"`
	CPUUserPct        *float64             `json:"cpu_user_pct,omitempty"`
	CPUSystemPct      *float64             `json:"cpu_system_pct,omitempty"`
	CPUIOWaitPct      *float64             `json:"cpu_iowait_pct,omitempty"`
	CPUStealPct       *float64             `json:"cpu_steal_pct,omitempty"`
	CPUIRQPct         *float64             `json:"cpu_irq_pct,omitempty"`
	Load1             *float64             `json:"load1,omitempty"`
	Load5             *float64             `json:"load5,omitempty"`
	Load15            *float64             `json:"load15,omitempty"`
	MemUsedBytes      *uint64              `json:"mem_used_bytes,omitempty"`
	MemTotalBytes     *uint64              `json:"mem_total_bytes,omitempty"`
	MemAvailableBytes *uint64              `json:"mem_available_bytes,omitempty"`
	MemCachedBytes    *uint64              `json:"mem_cached_bytes,omitempty"`
	MemBuffersBytes   *uint64              `json:"mem_buffers_bytes,omitempty"`
	SwapUsedBytes     *uint64              `json:"swap_used_bytes,omitempty"`
	SwapTotalBytes    *uint64              `json:"swap_total_bytes,omitempty"`
	DiskUsedBytes     *uint64              `json:"disk_used_bytes,omitempty"`
	DiskTotalBytes    *uint64              `json:"disk_total_bytes,omitempty"`
	DiskMount         string               `json:"disk_mount,omitempty"`
	DiskInodeUsedPct  *float64             `json:"disk_inode_used_pct,omitempty"`
	NetRxBytesPerSec  *float64             `json:"net_rx_bps,omitempty"`
	NetTxBytesPerSec  *float64             `json:"net_tx_bps,omitempty"`
	NetRxTotalBytes   *uint64              `json:"net_rx_total_bytes,omitempty"`
	NetTxTotalBytes   *uint64              `json:"net_tx_total_bytes,omitempty"`
	UptimeSec         *int64               `json:"uptime_sec,omitempty"`
	Static            *NodeTelemetryStatic `json:"static,omitempty"`

	// Detail (P1 operational) fields
	Mounts         []NodeTelemetryMount       `json:"mounts,omitempty"`
	NICs           []NodeTelemetryNIC         `json:"nics,omitempty"`
	DiskReadBps    *float64                   `json:"disk_read_bps,omitempty"`
	DiskWriteBps   *float64                   `json:"disk_write_bps,omitempty"`
	DiskReadIOPS   *float64                   `json:"disk_read_iops,omitempty"`
	DiskWriteIOPS  *float64                   `json:"disk_write_iops,omitempty"`
	DiskIOUtilPct  *float64                   `json:"disk_io_util_pct,omitempty"`
	TCPConn        *uint64                    `json:"tcp_conn,omitempty"`
	UDPConn        *uint64                    `json:"udp_conn,omitempty"`
	TCPEstablished *uint64                    `json:"tcp_established,omitempty"`
	FDUsed         *uint64                    `json:"fd_used,omitempty"`
	FDMax          *uint64                    `json:"fd_max,omitempty"`
	ProcessCount   *uint64                    `json:"process_count,omitempty"`
	ThreadCount    *uint64                    `json:"thread_count,omitempty"`
	PSICPUSome     *float64                   `json:"psi_cpu_some,omitempty"`
	PSIMemSome     *float64                   `json:"psi_mem_some,omitempty"`
	PSIIOSome      *float64                   `json:"psi_io_some,omitempty"`
	ClockSynced    *bool                      `json:"clock_synced,omitempty"`
	Capabilities   *NodeTelemetryCapabilities `json:"capabilities,omitempty"`
}

// TelemetrySeriesPoint is one time-series point at raw, 1m, or 10m resolution.
// All metric fields are pointers so missing data is strictly null (never 0).
type TelemetrySeriesPoint struct {
	TimestampUnix   int64    `json:"ts"`
	SampleCount     int      `json:"sample_count"`
	CPUAvg          *float64 `json:"cpu_avg,omitempty"`
	CPUMax          *float64 `json:"cpu_max,omitempty"`
	CPUIOWaitAvg    *float64 `json:"cpu_iowait_avg,omitempty"`
	CPUStealAvg     *float64 `json:"cpu_steal_avg,omitempty"`
	Load1Avg        *float64 `json:"load1_avg,omitempty"`
	Load1Max        *float64 `json:"load1_max,omitempty"`
	MemUsedAvg      *uint64  `json:"mem_used_avg,omitempty"`
	MemUsedMax      *uint64  `json:"mem_used_max,omitempty"`
	MemTotal        *uint64  `json:"mem_total,omitempty"`
	SwapUsedMax     *uint64  `json:"swap_used_max,omitempty"`
	SwapTotal       *uint64  `json:"swap_total,omitempty"`
	DiskUsedMax     *uint64  `json:"disk_used_max,omitempty"`
	DiskTotal       *uint64  `json:"disk_total,omitempty"`
	DiskIOUtilAvg   *float64 `json:"disk_io_util_avg,omitempty"`
	DiskReadBpsAvg  *float64 `json:"disk_read_bps_avg,omitempty"`
	DiskWriteBpsAvg *float64 `json:"disk_write_bps_avg,omitempty"`
	NetRxBpsAvg     *float64 `json:"net_rx_bps_avg,omitempty"`
	NetRxBpsMax     *float64 `json:"net_rx_bps_max,omitempty"`
	NetTxBpsAvg     *float64 `json:"net_tx_bps_avg,omitempty"`
	NetTxBpsMax     *float64 `json:"net_tx_bps_max,omitempty"`
	TCPEstabMax     *uint64  `json:"tcp_estab_max,omitempty"`
	PSICPUAvg       *float64 `json:"psi_cpu_avg,omitempty"`
	PSIIOAvg        *float64 `json:"psi_io_avg,omitempty"`
}

type NodeTelemetrySeriesParams struct {
	NodeID string `json:"node_id"`
	Since  int64  `json:"since,omitempty"`
	Until  int64  `json:"until,omitempty"`
}

type NodeTelemetrySeriesResult struct {
	NodeID     string                 `json:"node_id"`
	Resolution string                 `json:"resolution"`
	Points     []TelemetrySeriesPoint `json:"points"`
}

type NodeTelemetryStreamParams struct {
	NodeID string `json:"node_id,omitempty"`
}

type NodeTelemetryTrafficParams struct {
	Month string `json:"month,omitempty"`
}

type NodeTrafficMonthly struct {
	NodeID    string `json:"node_id"`
	Month     string `json:"month"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`
	UpdatedAt int64  `json:"updated_at"`
}
