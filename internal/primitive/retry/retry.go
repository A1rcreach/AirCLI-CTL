// Package retry runs an operation a bounded number of times with
// exponential backoff. It is deliberately small: no jitter library, no
// circuit breaker (airctl talks only to local services).
package retry

import (
	"context"
	"time"
)

// Policy bounds the attempts.
type Policy struct {
	// Attempts is the total number of tries (≥ 1).
	Attempts int
	// Base is the wait after the first failure; it doubles up to Max.
	Base time.Duration
	Max  time.Duration
}

// Do calls fn until it succeeds, fails with an error retryable rejects,
// the attempts are used up or ctx ends. It returns fn's last error (or
// ctx's error when ctx ended while waiting).
func Do(ctx context.Context, p Policy, retryable func(error) bool, fn func() error) error {
	wait := p.Base
	var err error
	for i := 0; ; i++ {
		if err = fn(); err == nil || i+1 >= p.Attempts || !retryable(err) {
			return err
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		if wait *= 2; p.Max > 0 && wait > p.Max {
			wait = p.Max
		}
	}
}
