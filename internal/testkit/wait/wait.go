// Package wait is shared test polling: wait until a condition holds,
// wait until a counter settles, or assert a value stays put for a window.
// Production code must not import it (archtest: testkit is support-only).
package wait

import (
	"testing"
	"time"
)

// DefaultPoll is the delay between probes.
const DefaultPoll = 10 * time.Millisecond

// DefaultTimeout bounds Eventually when the caller does not set one.
const DefaultTimeout = 5 * time.Second

// Eventually fails the test unless ok becomes true before DefaultTimeout.
func Eventually(t testing.TB, what string, ok func() bool) {
	t.Helper()
	EventuallyWithin(t, what, DefaultTimeout, ok)
}

// EventuallyWithin fails the test unless ok becomes true before timeout.
func EventuallyWithin(t testing.TB, what string, timeout time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(DefaultPoll)
	}
	t.Fatalf("never: %s", what)
}

// Settle waits until get() stops changing for quiet, then returns the value.
func Settle(t testing.TB, what string, get func() int, quiet time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(DefaultTimeout)
	last := get()
	quietUntil := time.Now().Add(quiet)
	for time.Now().Before(deadline) {
		time.Sleep(DefaultPoll)
		n := get()
		if n != last {
			last = n
			quietUntil = time.Now().Add(quiet)
			continue
		}
		if time.Now().After(quietUntil) {
			return last
		}
	}
	t.Fatalf("never settled: %s (last %d)", what, last)
	return 0
}

// Stable asserts get() stays at want for the whole window.
func Stable(t testing.TB, what string, get func() int, want int, window time.Duration) {
	t.Helper()
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		if n := get(); n != want {
			t.Fatalf("%s: got %d, want stable %d", what, n, want)
		}
		time.Sleep(DefaultPoll)
	}
}
