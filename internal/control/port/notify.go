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
	CancelUnsentGroupDeliveries(groupKey, reason string, now int64) (int64, error)

	// Delivery outbox & attempts
	EnqueueDelivery(d notify.DeliveryRecord) error
	ListDueDeliveries(now int64, limit int) ([]notify.DeliveryRecord, error)
	ClaimDelivery(id, leaseToken string, now, leaseUntil int64) (bool, error)
	CompleteDelivery(id, leaseToken string, state notify.DeliveryState, lastErr string, nextAttemptAt int64, attempt int, now int64) (bool, error)
	CancelDelivery(id, leaseToken, reason string, now int64) (bool, error)
	RecordAttempt(a notify.DeliveryAttempt) error
	PipelineStatus() (notify.PipelineStats, error)
}
