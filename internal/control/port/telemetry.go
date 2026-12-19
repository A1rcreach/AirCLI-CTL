package port

// Telemetry1mRow is a 1-minute aggregated host telemetry rollup for one node.
type Telemetry1mRow struct {
	NodeID   string  `json:"node_id"`
	BucketTS int64   `json:"bucket_ts"`
	CPUAvg   float64 `json:"cpu_avg"`
	MemUsed  uint64  `json:"mem_used"`
	MemTotal uint64  `json:"mem_total"`
	DiskUsed uint64  `json:"disk_used"`
	NetRxBps float64 `json:"net_rx_bps"`
	NetTxBps float64 `json:"net_tx_bps"`
}

// TrafficMonthlyRow is the cumulative monthly network traffic counter for one node.
type TrafficMonthlyRow struct {
	NodeID    string `json:"node_id"`
	Month     string `json:"month"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`
	LastRx    uint64 `json:"last_rx"`
	LastTx    uint64 `json:"last_tx"`
	UpdatedAt int64  `json:"updated_at"`
}

// TelemetryRepo persists 1-minute telemetry rollups and monthly traffic totals.
type TelemetryRepo interface {
	UpsertTelemetry1m(r Telemetry1mRow) error
	ListTelemetry1m(nodeID string, since int64) ([]Telemetry1mRow, error)
	RecordTrafficSample(nodeID, month string, rxTotal, txTotal uint64, now int64) error
	ListTrafficMonthly(month string) ([]TrafficMonthlyRow, error)
	RekeyTelemetryNode(fromID, toID string) error
}
