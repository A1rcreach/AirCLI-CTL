package resilience

import (
	"context"
	"time"
)

// Policy bounds a synchronous retry loop.
type Policy struct {
	// Attempts is the total number of tries (>= 1).
	Attempts int
	// Base is the wait after the first failure; it doubles up to Max.
	Base time.Duration
	Max  time.Duration
}

// Do calls fn until it succeeds, fails with an error retryable rejects,
// the attempts are used up, or ctx ends. It returns fn's last error (or
// ctx's error when ctx ended while waiting).
func Do(ctx context.Context, p Policy, retryable func(error) bool, fn func() error) error {
	attempts := max(p.Attempts, 1)
	cfg := BackoffConfig{Base: p.Base, Max: p.Max}
	var err error
	for i := 0; ; i++ {
		if err = fn(); err == nil || i+1 >= attempts || !retryable(err) {
			return err
		}
		wait := cfg.Delay(i, 0.5)
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}
