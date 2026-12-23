package notify

import "strings"

// Spoke->Hub dual-layer state-coalescing outbox limits and protocol bounds.
const (
	MaxForwardActiveFingerprints = 512
	MaxForwardEvents             = 1000
	MaxForwardEventsBytes        = 2 * 1024 * 1024
	MaxForwardTotalBytes         = 4 * 1024 * 1024
	ForwardResolvedRetentionSec  = 3600 // 1h
	ForwardQuotaMaxPerWindow     = 60
	ForwardQuotaWindowSec        = 600  // 10m
	ForwardOverflowQuietSec      = 1800 // 30m

	MaxReportBatchItems = 100
	MaxReportBatchBytes = 256 * 1024
	MaxReportItemBytes  = 8 * 1024
)

// AckedState tracks what state the Hub has acknowledged for a Spoke active fingerprint.
type AckedState string

const (
	AckNone     AckedState = "none"
	AckFiring   AckedState = "firing"
	AckResolved AckedState = "resolved"
)

// SeverityRank returns an ordering for severity (higher = more severe).
func SeverityRank(s Severity) int {
	switch s {
	case Info:
		return 1
	case Warn:
		return 2
	case Error:
		return 3
	case Critical:
		return 4
	default:
		return 0
	}
}

// IsSpokeReservedTopic reports topics a Spoke is forbidden from forging on Hub
// via p.States or p.Events (overflow travels exclusively on the dedicated Overflow field).
func IsSpokeReservedTopic(topic string) bool {
	if topic == "node.offline" || topic == "node.threshold" || strings.HasPrefix(topic, "node.threshold.") {
		return true
	}
	if strings.HasPrefix(topic, "notify.delivery.") || topic == "notify.spoke.abuse" || topic == "notify.spoke.overflow" {
		return true
	}
	return false
}

// ForwardActiveRecord is one row in notify_forward_active (Spoke core coalescing layer).
type ForwardActiveRecord struct {
	Fingerprint    string
	State          SignalState
	AckedState     AckedState
	StateSeq       int64
	Severity       Severity
	Topic          string
	Scope          string
	RepeatCount    int
	FlapCount      int
	FirstFiredAt   int64
	LastFiredAt    int64
	LastResolvedAt int64
	PayloadJSON    string
	UpdatedAt      int64
	ResolvedAt     int64
}

// ForwardEventRecord is one row in notify_forward_events (Spoke bounded event ring).
type ForwardEventRecord struct {
	EventSeq    int64
	Severity    Severity
	Topic       string
	Scope       string
	PayloadJSON string
	CreatedAt   int64
}

// ForwardMeta is the single row in notify_forward_meta.
type ForwardMeta struct {
	SpokeEpoch       string
	HubEpoch         string
	AckedStateSeq    int64
	AckedEventSeq    int64
	AckedOverflowSeq int64
	NextStateSeq     int64
	NextEventSeq     int64
	OverflowDropped  int64
	OverflowByTopic  map[string]int64
	OverflowTopFP    map[string]int64
	OverflowLastAt   int64
	OverflowActive   bool
	OverflowSeq      int64
}

// NodeCursorRecord is one row in notify_node_cursors on the Hub.
type NodeCursorRecord struct {
	NodeID             string
	SpokeEpoch         string
	LastStateSeq       int64
	LastEventSeq       int64
	LastOverflowSeq    int64
	LastSnapshotID     string
	SnapshotInProgress bool
	OverflowActive     bool
	LagEstimate        int64
	UpdatedAt          int64
}
