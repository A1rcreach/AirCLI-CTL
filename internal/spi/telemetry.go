package spi

import "context"

// HostSample is one Komari-grade whole-host telemetry point sampled by the
// host agent or spoke control plane.
type HostSample struct {
	TimestampUnix    int64   `json:"ts"`
	CPUPercent       float64 `json:"cpu_percent"`
	Load1            float64 `json:"load1"`
	Load5            float64 `json:"load5"`
	Load15           float64 `json:"load15"`
	MemUsedBytes     uint64  `json:"mem_used_bytes"`
	MemTotalBytes    uint64  `json:"mem_total_bytes"`
	SwapUsedBytes    uint64  `json:"swap_used_bytes"`
	SwapTotalBytes   uint64  `json:"swap_total_bytes"`
	DiskUsedBytes    uint64  `json:"disk_used_bytes"`
	DiskTotalBytes   uint64  `json:"disk_total_bytes"`
	NetRxBytesPerSec float64 `json:"net_rx_bps"`
	NetTxBytesPerSec float64 `json:"net_tx_bps"`
	NetRxTotalBytes  uint64  `json:"net_rx_total_bytes"`
	NetTxTotalBytes  uint64  `json:"net_tx_total_bytes"`
	UptimeSec        int64   `json:"uptime_sec"`
}

// HostTelemetry samples whole-host resource and network metrics.
type HostTelemetry interface {
	SampleHost(ctx context.Context) (HostSample, error)
}
