// Package resilience provides pure-logic reliability primitives: deterministic
// jittered exponential backoff, Retry-After parsing, bounded keyed token-bucket
// rate limiters, keyed half-open circuit breakers, and bounded retry loops.
// None of its functions read the wall clock or global random sources.
package resilience

import (
	"strconv"
	"strings"
	"time"
)

// BackoffConfig configures deterministic exponential backoff with optional jitter.
type BackoffConfig struct {
	Base time.Duration
	Max  time.Duration
	// JitterFraction is in [0, 1]. A value of 0.25 varies the delay within
	// [0.75*d, 1.25*d] (clamped to [0, Max] when Max > 0).
	JitterFraction float64
}

// Delay returns the wait duration for zero-based attempt (0 = first retry).
// jitterSample must be in [0, 1); callers supply deterministic or externally
// seeded values.
func (c BackoffConfig) Delay(attempt int, jitterSample float64) time.Duration {
	if c.Base <= 0 {
		return 0
	}
	if attempt < 0 {
		attempt = 0
	}
	d := c.Base
	for range attempt {
		if c.Max > 0 && d >= c.Max {
			d = c.Max
			break
		}
		if d > (1<<62)/2 {
			d = c.Max
			break
		}
		d *= 2
	}
	if c.Max > 0 && d > c.Max {
		d = c.Max
	}
	if c.JitterFraction > 0 {
		jf := min(c.JitterFraction, 1.0)
		s := max(0.0, min(jitterSample, 1.0))
		// Map [0, 1] -> [1-jf, 1+jf].
		factor := (1.0 - jf) + 2.0*jf*s
		d = time.Duration(float64(d) * factor)
		if d < 0 {
			d = 0
		}
		if c.Max > 0 && d > c.Max {
			d = c.Max
		}
	}
	return d
}

// ParseRetryAfter parses an HTTP Retry-After header (delta-seconds or HTTP-date)
// relative to now, clamping to [0, maxWait] when maxWait > 0.
func ParseRetryAfter(header string, now time.Time, maxWait time.Duration) (time.Duration, bool) {
	s := strings.TrimSpace(header)
	if s == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(s, 10, 64); err == nil {
		if secs < 0 {
			return 0, false
		}
		d := time.Duration(secs) * time.Second
		if maxWait > 0 && d > maxWait {
			d = maxWait
		}
		return d, true
	}
	for _, layout := range []string{time.RFC1123, time.RFC850, time.ANSIC} {
		if ts, err := time.Parse(layout, s); err == nil {
			d := ts.Sub(now)
			if d < 0 {
				d = 0
			}
			if maxWait > 0 && d > maxWait {
				d = maxWait
			}
			return d, true
		}
	}
	return 0, false
}
