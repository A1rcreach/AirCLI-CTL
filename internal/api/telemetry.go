package api

// Node real-time telemetry and monthly traffic query operations.
const (
	OpNodeTelemetryLatest  Op = "node.telemetry.latest"
	OpNodeTelemetrySeries  Op = "node.telemetry.series"
	OpNodeTelemetryTraffic Op = "node.telemetry.traffic"
)

type NodeTelemetrySample struct {
	NodeID           string  `json:"node_id"`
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

type NodeTelemetrySeriesParams struct {
	NodeID string `json:"node_id"`
	Since  int64  `json:"since,omitempty"`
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
