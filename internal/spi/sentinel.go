package spi

import (
	"context"
	"encoding/json"
	"time"
)

// SentinelFrameKind identifies the payload type carried by a SentinelEnvelope.
type SentinelFrameKind string

const (
	SentinelFrameStatic SentinelFrameKind = "static"
	SentinelFrameFast   SentinelFrameKind = "fast"
	SentinelFrameSlow   SentinelFrameKind = "slow"
)

// SentinelEnvelope is the unified telemetry frame emitted by Sentinel agents
// on both local (in-process) and remote (Spoke tunnel) lanes.
type SentinelEnvelope struct {
	NodeID string            `json:"node_id,omitempty"`
	Kind   SentinelFrameKind `json:"kind"`
	Seq    uint64            `json:"seq"`
	TS     int64             `json:"ts"`
	Data   json.RawMessage   `json:"data"`
}

// SentinelStatic holds slowly-changing host hardware and OS specifications.
type SentinelStatic struct {
	CPUModel      string `json:"cpu_model,omitempty"`
	LogicalCores  int    `json:"logical_cores,omitempty"`
	PhysicalCores int    `json:"physical_cores,omitempty"`
	Arch          string `json:"arch,omitempty"`
	Kernel        string `json:"kernel,omitempty"`
	OS            string `json:"os,omitempty"`
	BootTimeUnix  int64  `json:"boot_time_unix,omitempty"`
}

// SentinelFast holds high-frequency (P0, default 2s) scalar host metrics.
// Pointer fields distinguish missing/unbaselined readings (nil) from zero.
type SentinelFast struct {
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

// SentinelMount holds capacity and inode metrics for one local mountpoint.
type SentinelMount struct {
	Mount        string   `json:"mount"`
	FS           string   `json:"fs"`
	UsedBytes    uint64   `json:"used_bytes"`
	TotalBytes   uint64   `json:"total_bytes"`
	InodeUsedPct *float64 `json:"inode_used_pct,omitempty"`
}

// SentinelNIC holds per-interface throughput and error counters.
type SentinelNIC struct {
	Name   string   `json:"name"`
	RxBps  *float64 `json:"rx_bps,omitempty"`
	TxBps  *float64 `json:"tx_bps,omitempty"`
	RxErrs uint64   `json:"rx_errs"`
	TxErrs uint64   `json:"tx_errs"`
	RxDrop uint64   `json:"rx_drop"`
	TxDrop uint64   `json:"tx_drop"`
}

// SentinelSlow holds medium-frequency (P1, default 15s) operational metrics.
type SentinelSlow struct {
	DiskUsedBytes    *uint64         `json:"disk_used_bytes,omitempty"`
	DiskTotalBytes   *uint64         `json:"disk_total_bytes,omitempty"`
	DiskMount        string          `json:"disk_mount,omitempty"`
	DiskInodeUsedPct *float64        `json:"disk_inode_used_pct,omitempty"`
	Mounts           []SentinelMount `json:"mounts,omitempty"`
	DiskReadBps      *float64        `json:"disk_read_bps,omitempty"`
	DiskWriteBps     *float64        `json:"disk_write_bps,omitempty"`
	DiskReadIOPS     *float64        `json:"disk_read_iops,omitempty"`
	DiskWriteIOPS    *float64        `json:"disk_write_iops,omitempty"`
	DiskIOUtilPct    *float64        `json:"disk_io_util_pct,omitempty"`
	NICs             []SentinelNIC   `json:"nics,omitempty"`
	TCPConn          *uint64         `json:"tcp_conn,omitempty"`
	UDPConn          *uint64         `json:"udp_conn,omitempty"`
	TCPEstablished   *uint64         `json:"tcp_established,omitempty"`
	FDUsed           *uint64         `json:"fd_used,omitempty"`
	FDMax            *uint64         `json:"fd_max,omitempty"`
	ProcessCount     *uint64         `json:"process_count,omitempty"`
	ThreadCount      *uint64         `json:"thread_count,omitempty"`
	PSICPUSome       *float64        `json:"psi_cpu_some,omitempty"`
	PSIMemSome       *float64        `json:"psi_mem_some,omitempty"`
	PSIIOSome        *float64        `json:"psi_io_some,omitempty"`
	ClockSynced      *bool           `json:"clock_synced,omitempty"`
}

// SentinelSink receives typed telemetry envelopes from a SentinelRunner.
type SentinelSink interface {
	Push(ctx context.Context, env SentinelEnvelope) error
}

// SentinelRunner runs multi-rate Sentinel host collection and pushes envelopes to sink.
type SentinelRunner interface {
	Run(ctx context.Context, fastInterval time.Duration, sink SentinelSink) error
}
