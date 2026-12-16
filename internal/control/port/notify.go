package port

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
)

// Recipient is one person a channel delivers to.
type Recipient struct {
	User  string
	Email string // email channel only; always empty for now
}

// NotifyChannel delivers a stored notification outside the inbox. The
// inbox itself is the notifications table (app/notify); other channels
// are adapters.
type NotifyChannel interface {
	ID() string
	// Deliver must treat idempotencyKey as the stable identity of this
	// notification/channel pair. A retry after a process crash may repeat it.
	Deliver(ctx context.Context, n notify.Notification, to []Recipient, idempotencyKey string) error
}

// NotificationDelivery is one durable channel delivery awaiting a retry.
type NotificationDelivery struct {
	Notification notify.Notification
	Channel      string
}

// NotifyFilter selects notifications for a reader.
type NotifyFilter struct {
	UnreadOnly bool
	Topic      string
	Severity   string
	BeforeID   int64 // page: ids below this (0 = newest)
	Limit      int   // ≤ 200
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

// NotificationRepo is the inbox. Owned by app/notify. Read marks are per
// reader; a reader only ever touches notifications visible to them.
type NotificationRepo interface {
	// NotifyUpsert is how UpsertNotification changed the inbox.
	// UpsertNotification inserts, or for an existing dedupe key bumps
	// count/last_at and clears read marks (unread again for everyone).
	// NotifyReplay means the event key was already applied (no change).
	UpsertNotification(n notify.Notification) (notify.Notification, NotifyUpsert, error)
	ListNotifications(r NotifyReader, f NotifyFilter) ([]NotifyView, error)
	CountNotifications(r NotifyReader) (total, unread int64, err error)
	MarkRead(r NotifyReader, ids []int64, at int64) (int64, error)
	MarkUnread(r NotifyReader, ids []int64) (int64, error)
	MarkAllRead(r NotifyReader, at int64) (int64, error)
	ListNotificationDeliveries(retryBefore, staleBefore int64, limit int) ([]NotificationDelivery, error)
	ClaimNotificationDelivery(id int64, channel string, now, staleBefore int64) (bool, error)
	RecordDelivery(id int64, channel, state, errText string, at int64) error
	PruneNotifications(before int64) (int64, error)
	// ResolveNotifications ends the open notification of a dedupe key: it
	// leaves the lists and the unread counts (a later upsert of the key
	// opens it again). It returns how many it ended.
	ResolveNotifications(dedupeKey string, at int64) (int64, error)
}
