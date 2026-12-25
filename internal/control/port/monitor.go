package port

// Finding is a stored monitor finding (times in unix milliseconds: the
// scan times the host agent reported).
type Finding struct {
	ID                              int64
	Key, Kind, Subject, Detail      string
	Severity                        string
	Declared                        bool
	FirstSeen, LastSeen, ResolvedAt int64
	LastNotified                    int64 // unix ms; 0 = never notified
}

// ScanChunk is one page of a scan report awaiting assembly.
type ScanChunk struct {
	ScanID   string
	Index    int
	Total    int
	Findings []byte // JSON []FsFinding
}

// ScanSummary is the control-plane copy of a scan's summary event.
type ScanSummary struct {
	ScanID        string
	Mode          string
	Complete      bool
	StartedAt     int64
	FindingCount  int
	Chunks        int
	ResolveBefore int64 // host hint; control recomputes from CompleteScans + setting
}

// MetricPoint is one stored value of a service's metric (ctl.db
// monitor_points; one per service, metric and moment).
type MetricPoint struct {
	ServiceID, Metric string
	At                int64 // unix ms
	Value             float64
}

// SeriesRepo is the time-series store the monitor's collection writes
// and its query layer reads (pages and alert evaluation alike).
type SeriesRepo interface {
	// PutPoints stores points (a point already stored is replaced).
	PutPoints(ps []MetricPoint) error
	// PrunePoints drops a service's points older than before.
	PrunePoints(serviceID string, before int64) (int, error)
	// KeepPoints drops the points of every service not in keep (the
	// services that exist).
	KeepPoints(keep []string) (int, error)
	// ListPoints reads a service's points of metrics (none = all) in
	// [since, until], oldest first, at most MaxListPoints.
	ListPoints(serviceID string, metrics []string, since, until int64) ([]MetricPoint, error)
}

// MaxListPoints bounds one ListPoints.
const MaxListPoints = 200000

// MonitorRepo keeps the findings of the host agent's scans (ctl.db
// monitor_findings). Owned by control/app/monitor.
type MonitorRepo interface {
	OpenFindingKeys() (map[string]bool, error)
	PutFinding(f Finding, now int64) (fresh bool, err error)
	MarkNotified(keys []string, at int64) error
	ResolveFindings(cutoff, now int64) ([]string, error)
	PruneResolved(before int64) (int, error)
	ListFindings(openOnly bool) ([]Finding, error)

	RecordCompleteScan(startedAt int64) error
	// CompleteScanCutoff returns StartedAt of index (n-1) in newest-first
	// complete scans including the one just recorded. ok false if fewer than n.
	CompleteScanCutoff(n int) (cutoff int64, ok bool, err error)

	PutScanChunk(c ScanChunk) error
	PutScanSummary(s ScanSummary) (ready bool, err error)
	TakeScanReport(scanID string) (summary ScanSummary, findingsJSON []byte, ok bool, err error)

	SeriesRepo

	PutFiringAlert(a FiringAlert) error
	DeleteFiringAlert(alertKey string) error
	ListFiringAlerts() ([]FiringAlert, error)
	OutboxEnqueueRepo
}

// FiringAlert is the durable firing state of one monitor alert rule in ctl.db.
type FiringAlert struct {
	AlertKey    string
	ServiceID   string
	ServiceName string
	RuleJSON    string
	Measure     float64
	Since       int64
	UpdatedAt   int64
}
