// Package leak provides deterministic goroutine baseline checking for tests.
// Production code must not import it (archtest: testkit is support-only).
package leak

import (
	"runtime"
	"testing"
	"time"
)

// DefaultTimeout bounds how long Check waits for background goroutines to wind down.
const DefaultTimeout = 3 * time.Second

// Check records the current goroutine count and registers a t.Cleanup that
// fails the test if goroutines do not return to <= baseline within DefaultTimeout.
func Check(t testing.TB) {
	t.Helper()
	baseline := runtime.NumGoroutine()
	t.Cleanup(func() {
		t.Helper()
		AssertConverged(t, baseline, DefaultTimeout)
	})
}

// AssertConverged waits up to timeout for runtime.NumGoroutine() to drop to
// <= baseline, failing t with a stack dump if goroutines remain leaked.
func AssertConverged(t testing.TB, baseline int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		cur := runtime.NumGoroutine()
		if cur <= baseline {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 64<<10)
			n := runtime.Stack(buf, true)
			t.Fatalf("goroutine leak: baseline=%d current=%d\n%s", baseline, cur, buf[:n])
		}
		runtime.Gosched()
	}
}
