package port

// TelemetryRollupRow is one aggregated 1-minute or 10-minute host telemetry bucket.
// Nullable pointer fields distinguish uncollected metrics (SQL NULL) from 0.
type TelemetryRollupRow struct {
	NodeID          string
	BucketTS        int64
	SampleCount     int
	CPUAvg          *float64
	CPUMax          *float64
	CPUIOWaitAvg    *float64
	CPUStealAvg     *float64
	Load1Avg        *float64
	Load1Max        *float64
	MemUsedAvg      *uint64
	MemUsedMax      *uint64
	MemTotal        *uint64
	SwapUsedMax     *uint64
	SwapTotal       *uint64
	DiskUsedMax     *uint64
	DiskTotal       *uint64
	DiskIOUtilAvg   *float64
	DiskReadBpsAvg  *float64
	DiskWriteBpsAvg *float64
	NetRxBpsAvg     *float64
	NetRxBpsMax     *float64
	NetTxBpsAvg     *float64
	NetTxBpsMax     *float64
	TCPEstabMax     *uint64
	PSICPUAvg       *float64
	PSIIOAvg        *float64
}

// TrafficMonthlyRow is the cumulative monthly network traffic counter for one node.
type TrafficMonthlyRow struct {
	NodeID    string
	Month     string
	RxBytes   uint64
	TxBytes   uint64
	LastRx    uint64
	LastTx    uint64
	UpdatedAt int64
}

// TelemetryRepo persists dual-tier Sentinel rollups and monthly traffic totals.
type TelemetryRepo interface {
	UpsertRollup1m(r TelemetryRollupRow) error
	ListRollup1m(nodeID string, since, until int64) ([]TelemetryRollupRow, error)
	UpsertRollup10m(r TelemetryRollupRow) error
	ListRollup10m(nodeID string, since, until int64) ([]TelemetryRollupRow, error)
	Aggregate1mTo10m(nodeID string, bucket10m int64) (TelemetryRollupRow, bool, error)
	PruneRollup1m(beforeTS int64, limit int) (int64, error)
	PruneRollup10m(beforeTS int64, limit int) (int64, error)
	RecordTrafficSample(nodeID, month string, rxTotal, txTotal uint64, now int64) error
	ListTrafficMonthly(month string) ([]TrafficMonthlyRow, error)
	RekeyTelemetryNode(fromID, toID string) error
}
