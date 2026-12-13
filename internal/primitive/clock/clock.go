// Package clock is the time source. Production code reads the time only
// through a Clock (archtest rule clock); System is the one place that
// calls time.Now.
package clock

import "time"

// Clock reads the time.
type Clock interface{ Now() time.Time }

// System is the system clock.
type System struct{}

// Now returns the current time.
func (System) Now() time.Time { return time.Now() }
