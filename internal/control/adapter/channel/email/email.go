// Package email is the reserved email notification channel. It is not
// implemented: enabling it is refused at startup.
package email

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Channel is the email channel slot.
type Channel struct{}

var _ port.NotifyChannel = Channel{}

// ID is "email".
func (Channel) ID() string { return "email" }

// Deliver is unsupported.
func (Channel) Deliver(context.Context, notify.Notification, []port.Recipient, string) error {
	return fmt.Errorf("email channel: %w", fault.Unsupported)
}
