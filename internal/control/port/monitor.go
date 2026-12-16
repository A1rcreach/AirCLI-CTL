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

// MonitorRepo keeps the findings of the host agent's scans (ctl.db
// monitor_findings). Owned by control/app/monitor.
type MonitorRepo interface {
	// OpenFindingKeys lists the keys of the open findings.
	OpenFindingKeys() (map[string]bool, error)
	// PutFinding upserts an open finding by key, seen at now; fresh
	// reports whether a new open finding was created (first sighting or
	// recurrence).
	PutFinding(f Finding, now int64) (fresh bool, err error)
	// MarkNotified records that open findings were notified or reminded at at.
	MarkNotified(keys []string, at int64) error
	// ResolveFindings resolves the open findings last seen before cutoff
	// and returns their keys (for closing matching notifications).
	ResolveFindings(cutoff, now int64) ([]string, error)
	// PruneResolved deletes resolved findings last resolved before before
	// (unix ms).
	PruneResolved(before int64) (int, error)
	ListFindings(openOnly bool) ([]Finding, error)
}
