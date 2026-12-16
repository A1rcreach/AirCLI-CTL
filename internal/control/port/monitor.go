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

// HistoryPoint is one resource sample for a service.
type HistoryPoint struct {
	ServiceID string
	At        int64 // unix ms
	CPU       float64
	Memory    int64
	Raw       []byte // JSON api.Sample or subset
}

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

	PutHistoryPoint(p HistoryPoint) error
	PruneHistory(serviceID string, before int64) (int, error)
	ListHistory(serviceID string, since, until int64, limit int) ([]HistoryPoint, error)
}
