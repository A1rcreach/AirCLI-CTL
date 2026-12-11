// Package clock implements port.Clock with the system clock. It is the
// only production package that calls time.Now (archtest rule clock).
package clock

import "time"

// System is the system clock.
type System struct{}

// Now returns the current time.
func (System) Now() time.Time { return time.Now() }
