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
	Info     Severity = "info"
	Warn     Severity = "warning"
	Error    Severity = "error"
	Critical Severity = "critical"
)

// AudienceKind names who a notification is for.
type AudienceKind string

const (
	Admins  AudienceKind = "admins"
	Account AudienceKind = "account"
	Role    AudienceKind = "role"
)

// Audience is the recipients of a notification.
type Audience struct {
	Kind  AudienceKind `json:"kind"`
	Value string       `json:"value,omitempty"` // account or role name; empty for admins
}

// Text is a title or body: a catalog key (notify.<topic>.title or
// .body…) and the values of its placeholders; readers render it in their
// language. A Text without a key is no text.
type Text struct {
	Key  string            `json:"key"`
	Args map[string]string `json:"args,omitempty"`
}

// T builds a Text from a key and name, value pairs.
func T(key string, kv ...string) Text {
	t := Text{Key: key}
	if len(kv) > 0 {
		t.Args = make(map[string]string, len(kv)/2)
		for i := 0; i+1 < len(kv); i += 2 {
			t.Args[kv[i]] = kv[i+1]
		}
	}
	return t
}

// Limits on producer-supplied text.
const (
	MaxKey  = 96
	MaxArgs = 12
	MaxArg  = 4096 // bytes of one placeholder value
)

func (t Text) check(what string, required bool) error {
	switch {
	case t.Key == "" && !required && len(t.Args) == 0:
		return nil
	case len(t.Key) > MaxKey || !strings.HasPrefix(t.Key, "notify.") || strings.ContainsFunc(t.Key, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_')
	}):
		return fmt.Errorf("notification %s key %q is not a notify.* catalog key", what, t.Key)
	case len(t.Args) > MaxArgs:
		return fmt.Errorf("notification %s has more than %d arguments", what, MaxArgs)
	}
	for k, v := range t.Args {
		switch {
		case k == "" || len(k) > 32 || strings.ContainsFunc(k, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r == '_') }):
			return fmt.Errorf("notification %s argument name %q is not a lower-case word", what, k)
		case len(v) > MaxArg:
			return fmt.Errorf("notification %s argument %s exceeds %d bytes", what, k, MaxArg)
		case strings.ContainsFunc(v, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }):
			return fmt.Errorf("notification %s argument %s has control characters", what, k)
		case redact.Carries(v):
			return errors.New("notification text looks like it carries a secret")
		}
	}
	return nil
}

// Draft is what producers hand in.
type Draft struct {
	NodeID    string
	Topic     string
	Severity  Severity
	Subject   string
	Title     Text
	Body      Text // Key "" = no body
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
	// EventKey is the host agent event the notification came from (stored in
	// notification_events: once per key); "" for the control service's own.
	EventKey string
}

// Validate checks a draft before it is stored.
func (d Draft) Validate() error {
	switch {
	case d.Topic == "" || len(d.Topic) > 64 || strings.ContainsFunc(d.Topic, unicode.IsSpace):
		return errors.New("notification topic must be a short word")
	case d.Severity != Info && d.Severity != Warn && d.Severity != Error && d.Severity != Critical:
		return fmt.Errorf("notification severity %q is not info|warning|error|critical", d.Severity)
	}
	if err := d.Title.check("title", true); err != nil {
		return err
	}
	if err := d.Body.check("body", false); err != nil {
		return err
	}
	switch d.Audience.Kind {
	case Admins:
		if d.Audience.Value != "" {
			return errors.New("admins audience takes no value")
		}
	case Account, Role:
		if d.Audience.Value == "" {
			return fmt.Errorf("%s audience needs a name", d.Audience.Kind)
		}
	default:
		return fmt.Errorf("notification audience %q is not admins|account|role", d.Audience.Kind)
	}
	return nil
}

// SafeError makes a delivery or store error safe to persist and show: secret-
// looking values are masked and the line is capped.
func SafeError(message string) string {
	message = redact.Line(message)
	if len(message) > 1024 {
		return message[:1024]
	}
	return message
}
