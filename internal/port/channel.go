package port

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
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
	Deliver(ctx context.Context, n notify.Notification, to []Recipient) error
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

// NotifyReader is who reads the inbox: a user, their groups, and
// whether they see the admins audience.
type NotifyReader struct {
	User   string
	Groups []string
	Admin  bool
}
