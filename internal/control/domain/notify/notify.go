// Package notify is the notification model: what producers hand in
// (Draft), who it is for (Audience) and the rules a draft must satisfy.
package notify

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
)

// Severity of a notification.
type Severity string

const (
	Info  Severity = "info"
	Warn  Severity = "warn"
	Error Severity = "error"
)

// AudienceKind names who a notification is for.
type AudienceKind string

const (
	Admins AudienceKind = "admins"
	User   AudienceKind = "user"
	Role   AudienceKind = "role"
)

// Audience is the recipients of a notification.
type Audience struct {
	Kind  AudienceKind `json:"kind"`
	Value string       `json:"value,omitempty"` // account or role name; empty for admins
}

// Limits on producer-supplied text.
const (
	MaxTitle = 120
	MaxBody  = 4096
)

// Draft is what producers hand in.
type Draft struct {
	Topic     string
	Severity  Severity
	Subject   string
	Title     string
	Body      string
	Audience  Audience
	DedupeKey string // empty = never merged
}

// Notification is a stored draft.
type Notification struct {
	ID int64
	Draft
	Count     int
	CreatedAt int64
	LastAt    int64
	// EventKey is the daemon event the notification came from (stored in
	// notification_events: once per key); "" for the CTL service's own.
	EventKey string
}

// Validate checks a draft before it is stored.
func (d Draft) Validate() error {
	switch {
	case d.Topic == "" || len(d.Topic) > 64 || strings.ContainsFunc(d.Topic, unicode.IsSpace):
		return errors.New("notification topic must be a short word")
	case d.Severity != Info && d.Severity != Warn && d.Severity != Error:
		return fmt.Errorf("notification severity %q is not info|warn|error", d.Severity)
	case d.Title == "" || len(d.Title) > MaxTitle || strings.ContainsFunc(d.Title, unicode.IsControl):
		return fmt.Errorf("notification title must be 1..%d bytes without control characters", MaxTitle)
	case len(d.Body) > MaxBody:
		return fmt.Errorf("notification body exceeds %d bytes", MaxBody)
	case strings.ContainsFunc(d.Body, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }):
		return errors.New("notification body has control characters")
	case redact.Carries(d.Title) || redact.Carries(d.Body):
		return errors.New("notification text looks like it carries a secret")
	}
	switch d.Audience.Kind {
	case Admins:
		if d.Audience.Value != "" {
			return errors.New("admins audience takes no value")
		}
	case User, Role:
		if d.Audience.Value == "" {
			return fmt.Errorf("%s audience needs a name", d.Audience.Kind)
		}
	default:
		return fmt.Errorf("notification audience %q is not admins|user|role", d.Audience.Kind)
	}
	return nil
}
