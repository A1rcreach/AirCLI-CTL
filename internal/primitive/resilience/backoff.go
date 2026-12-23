// Package resilience provides pure-logic reliability primitives: deterministic
// jittered exponential backoff, Retry-After parsing, bounded keyed token-bucket
// rate limiters, keyed half-open circuit breakers, and bounded retry loops.
// None of its functions read the wall clock or global random sources.
package resilience

import (
	"errors"
	"math"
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

const maxDuration = time.Duration(math.MaxInt64)

// maxDurationFloat is 2^63, the smallest float64 that does not fit in an int64.
const maxDurationFloat = 0x1p63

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
	capDur := maxDuration
	if c.Max > 0 {
		capDur = c.Max
	}
	d := c.Base
	if d > capDur {
		d = capDur
	}
	for range attempt {
		if d >= capDur {
			d = capDur
			break
		}
		if d > capDur/2 {
			d = capDur
			break
		}
		d *= 2
	}
	if c.JitterFraction > 0 {
		jf := min(c.JitterFraction, 1.0)
		s := max(0.0, min(jitterSample, 1.0))
		// Map [0, 1] -> [1-jf, 1+jf].
		factor := (1.0 - jf) + 2.0*jf*s
		scaled := float64(d) * factor
		if scaled <= 0 {
			d = 0
		} else if scaled >= float64(capDur) || scaled >= maxDurationFloat {
			// float64(math.MaxInt64) rounds up to 2^63, so a jittered value in
			// [MaxInt64, 2^63) would slip past the capDur check and convert to a
			// negative Duration. Clamp anything >= 2^63 explicitly.
			d = capDur
		} else {
			d = time.Duration(scaled)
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
	if isASCIIDigits(s) {
		capDur := maxDuration
		if maxWait > 0 {
			capDur = maxWait
		}
		secs, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) {
				return capDur, true
			}
			return 0, false
		}
		const maxSecs = math.MaxInt64 / int64(time.Second)
		if secs > maxSecs {
			return capDur, true
		}
		if maxWait > 0 && secs > int64(maxWait/time.Second) {
			return maxWait, true
		}
		d := time.Duration(secs) * time.Second
		if d > capDur {
			d = capDur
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

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
