package port

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
)

// SendResult is the outcome metadata of a channel delivery attempt.
type SendResult struct {
	StatusCode int
	RetryAfter string
}

// ChannelSender delivers a message over one concrete channel adapter kind.
type ChannelSender interface {
	Kind() notify.ChannelKind
	Send(ctx context.Context, ch notify.Channel, secret []byte, msg notify.DeliveryMessage) (SendResult, error)
}

// DeliveryFilter filters notify_deliveries for DLQ & delivery inspection.
type DeliveryFilter struct {
	State     string
	ChannelID string
	GroupKey  string
	Topic     string
	Cursor    string
	Limit     int
}

// NotifyFilter selects notifications for a reader.
type NotifyFilter struct {
	UnreadOnly bool
	Topic      string
	Severity   string
	BeforeID   int64 // page: ids below this (0 = newest)
	Limit      int   // <= 200
}

// NotifyView is a notification as one reader sees it.
type NotifyView struct {
	notify.Notification
	Read   bool
	ReadAt int64
}

// NotifyReader is who reads the inbox: an account, its roles, and
// whether it sees the admins audience.
type NotifyReader struct {
	User  string
	Roles []string
	Admin bool
}

// NotifyUpsert is the outcome of UpsertNotification.
type NotifyUpsert int

const (
	NotifyInserted NotifyUpsert = iota // new row
	NotifyUpdated                      // existing dedupe key bumped
	NotifyReplay                       // event key already applied; no change
)

// NotificationRepo is the inbox and delivery outbox owned by app/notify.
type NotificationRepo interface {
	// Inbox operations
	UpsertNotification(n notify.Notification) (notify.Notification, NotifyUpsert, error)
	ListNotifications(r NotifyReader, f NotifyFilter) ([]NotifyView, error)
	CountNotifications(r NotifyReader) (total, unread int64, err error)
	MarkRead(r NotifyReader, ids []int64, at int64) (int64, error)
	MarkUnread(r NotifyReader, ids []int64) (int64, error)
	MarkAllRead(r NotifyReader, at int64) (int64, error)
	PruneNotifications(before int64) (int64, error)
	PruneSignals(before int64) (int64, error)
	ResolveNotifications(dedupeKey string, at int64) (int64, error)

	// Channel CRUD
	CreateChannel(ch notify.Channel) error
	GetChannel(id string) (notify.Channel, bool, error)
	GetChannelByName(name string) (notify.Channel, bool, error)
	ListChannels() ([]notify.Channel, error)
	ListEnabledChannels() ([]notify.Channel, error)
	UpdateChannel(ch notify.Channel) error
	DeleteChannel(id string) (bool, error)

	// Signal & group tracking
	UpsertSignal(s notify.SignalRecord) (notify.SignalRecord, bool, error)
	ResolveSignalByFingerprint(fp string, resolvedAt int64) (notify.SignalRecord, bool, error)
	GetSignal(id string) (notify.SignalRecord, bool, error)
	CountActiveSignals(nodeID string) (nodeActive, globalActive int64, err error)
	UpsertGroup(groupKey string, waitUntil, repeatSec, now int64) (alreadySent bool, err error)
	MarkGroupSent(groupKey string, now int64) error
	CancelUnsentSignalDeliveries(signalID, defaultGroupKey, reason string, now int64) (int64, error)

	// Delivery outbox & attempts
	EnqueueDelivery(d notify.DeliveryRecord) error
	ListDueDeliveries(now int64, limit int) ([]notify.DeliveryRecord, error)
	ClaimDelivery(id, leaseToken string, now, leaseUntil int64) (bool, error)
	CompleteDelivery(id, leaseToken string, state notify.DeliveryState, lastErr string, nextAttemptAt int64, attempt int, now int64) (bool, error)
	CancelDelivery(id, leaseToken, reason string, now int64) (bool, error)
	RecordAttempt(a notify.DeliveryAttempt) error
	OutboxEnqueueRepo
	PipelineStatus() (notify.PipelineStats, error)

	// Spoke dual-layer state-coalescing forward outbox (3 tables)
	ForwardMetaGet() (notify.ForwardMeta, bool, error)
	ForwardMetaPut(m notify.ForwardMeta) error
	ForwardActiveGet(fp string) (notify.ForwardActiveRecord, bool, error)
	ForwardActivePut(r notify.ForwardActiveRecord) error
	ForwardActiveDelete(fp string) error
	ForwardActiveListPending(afterSeq int64, limit int) ([]notify.ForwardActiveRecord, error)
	ForwardActiveListSnapshot(afterFP string, limit int) ([]notify.ForwardActiveRecord, error)
	ForwardActiveStats() (count int, totalBytes int64, err error)
	ForwardActiveEvictOne() (fp, topic string, evicted bool, err error)
	ForwardActiveAck(maxSeq int64, rejected map[int64]bool, now int64) error
	ForwardActivePruneResolved(before int64) (int64, error)
	ForwardEventInsert(r notify.ForwardEventRecord) (int64, error)
	ForwardEventListPending(afterSeq int64, limit int) ([]notify.ForwardEventRecord, error)
	ForwardEventStats() (count int, totalBytes int64, err error)
	ForwardPendingCounts(ackedStateSeq, ackedEventSeq int64) (pendingStates, pendingEvents int64, err error)
	ForwardEventEvictOne() (topic string, evicted bool, err error)
	ForwardEventDeleteUpTo(seq int64) error
	ForwardEventDeleteSeqs(seqs []int64) error
	ForwardWipeAll() error

	// Hub spoke-report receiver (meta epoch, node auth in same tx, node cursors)
	MetaGet(key string) (string, bool, error)
	MetaSet(key, val string) error
	NodeAuthInfo(nodeID string) (status string, labels map[string]string, exists bool, err error)
	NodeCursorGet(nodeID string) (notify.NodeCursorRecord, bool, error)
	NodeCursorPut(c notify.NodeCursorRecord) error
	NodeCursorDelete(nodeID string) error
	ResolveNodeSignals(nodeID string, now int64) (int64, error)
	SpokeMetricsSummary() (lagMax int64, overflowNodes int64, err error)

	// Policy engine: routes, silences, inhibit rules
	CreateRoute(r notify.Route) error
	UpdateRoute(r notify.Route) error
	DeleteRoute(id string) (bool, error)
	GetRoute(id string) (notify.Route, bool, error)
	ListRoutes() ([]notify.Route, error)

	CreateSilence(s notify.Silence) error
	UpdateSilence(s notify.Silence) error
	DeleteSilence(id string) (bool, error)
	GetSilence(id string) (notify.Silence, bool, error)
	ListSilences() ([]notify.Silence, error)

	CreateInhibitRule(r notify.InhibitRule) error
	UpdateInhibitRule(r notify.InhibitRule) error
	DeleteInhibitRule(id string) (bool, error)
	GetInhibitRule(id string) (notify.InhibitRule, bool, error)
	ListInhibitRules() ([]notify.InhibitRule, error)

	// Active signals & one-tier escalation
	ListActiveSignals() ([]notify.SignalRecord, error)
	FirstFiringSignalInGroup(groupKey string) (notify.SignalRecord, bool, error)
	ArmGroupEscalation(groupKey, signalID string, escalateAt int64, channelIDs []string, now int64) error
	ListDueEscalations(now int64, limit int) ([]notify.GroupRecord, error)
	MarkGroupEscalated(groupKey string, now int64) (bool, error)
	CancelGroupEscalation(groupKey string, now int64) error
	ListDueRepeats(now, afterDueAt int64, afterGroupKey string, limit int) ([]notify.GroupRecord, error)
	ClaimGroupRepeat(groupKey string, prevLastSentAt, now int64) (bool, error)
	UpdateGroupRepeatInterval(groupKey string, repeatSec, now int64) error
	ResolveEmptyGroup(groupKey string, now int64) error

	// DLQ & delivery inspection
	ListDeliveries(f DeliveryFilter) ([]notify.DeliveryRecord, string, error)
	GetDelivery(id string) (notify.DeliveryRecord, bool, error)
	ListDeliveryAttempts(deliveryID string) ([]notify.DeliveryAttempt, error)
	ReplayDelivery(id string, now int64) (bool, error)
	DiscardDelivery(id, reason string, now int64) (bool, error)
}
