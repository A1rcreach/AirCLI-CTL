package resilience

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

func TestBackoffAndParseRetryAfter(t *testing.T) {
	cfg := BackoffConfig{Base: time.Second, Max: 10 * time.Second, JitterFraction: 0.25}
	if d := cfg.Delay(0, 0.5); d != time.Second {
		t.Fatalf("attempt 0 mid jitter = %v, want 1s", d)
	}
	if d := cfg.Delay(0, 0.0); d != 750*time.Millisecond {
		t.Fatalf("attempt 0 min jitter = %v, want 750ms", d)
	}
	if d := cfg.Delay(0, 1.0); d != 1250*time.Millisecond {
		t.Fatalf("attempt 0 max jitter = %v, want 1.25s", d)
	}
	if d := cfg.Delay(10, 1.0); d != 10*time.Second {
		t.Fatalf("capped attempt = %v, want 10s", d)
	}

	// Max <= 0 boundary and huge attempt must never return 0 or negative.
	unbounded := BackoffConfig{Base: time.Second, Max: 0, JitterFraction: 0.25}
	if d := unbounded.Delay(100, 0.5); d <= 0 {
		t.Fatalf("unbounded huge attempt returned %v, want > 0", d)
	}
	if d := unbounded.Delay(100, 1.0); d != time.Duration(math.MaxInt64) {
		t.Fatalf("unbounded huge attempt max jitter = %v, want MaxInt64", d)
	}
	negMax := BackoffConfig{Base: time.Second, Max: -time.Second}
	if d := negMax.Delay(80, 0.5); d != time.Duration(math.MaxInt64) {
		t.Fatalf("negMax huge attempt = %v, want MaxInt64", d)
	}

	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	if d, ok := ParseRetryAfter("42", now, time.Minute); !ok || d != 42*time.Second {
		t.Fatalf("ParseRetryAfter delta = (%v, %v)", d, ok)
	}
	if d, ok := ParseRetryAfter("999", now, time.Minute); !ok || d != time.Minute {
		t.Fatalf("ParseRetryAfter clamped = (%v, %v)", d, ok)
	}
	// Overflow boundaries: MaxInt64, MaxInt64+1, huge decimal
	for _, huge := range []string{"9223372036854775807", "9223372036854775808", "99999999999999999999999"} {
		if d, ok := ParseRetryAfter(huge, now, 15*time.Minute); !ok || d != 15*time.Minute {
			t.Fatalf("ParseRetryAfter(%q, 15m) = (%v, %v), want (15m, true)", huge, d, ok)
		}
		if d, ok := ParseRetryAfter(huge, now, 0); !ok || d != time.Duration(math.MaxInt64) {
			t.Fatalf("ParseRetryAfter(%q, 0) = (%v, %v), want (MaxInt64, true)", huge, d, ok)
		}
	}
	if _, ok := ParseRetryAfter("-5", now, time.Minute); ok {
		t.Fatalf("expected negative Retry-After to return false")
	}
	httpDate := now.Add(25 * time.Second).Format(time.RFC1123)
	if d, ok := ParseRetryAfter(httpDate, now, time.Minute); !ok || d != 25*time.Second {
		t.Fatalf("ParseRetryAfter date = (%v, %v)", d, ok)
	}
	if _, ok := ParseRetryAfter("invalid", now, time.Minute); ok {
		t.Fatalf("expected invalid Retry-After to return false")
	}
}

func TestKeyedLimiterEvictionAndRate(t *testing.T) {
	lim := NewKeyedLimiter[string](LimiterConfig{
		Rate:    1,
		Burst:   2,
		MaxKeys: 2,
		IdleTTL: 10 * time.Second,
	})
	t0 := time.Unix(1000, 0)
	if !lim.Allow("a", t0) {
		t.Fatalf("expected 1st burst token for a")
	}
	if !lim.Allow("a", t0) {
		t.Fatalf("expected 2nd burst token for a")
	}
	if lim.Allow("a", t0) {
		t.Fatalf("expected 3rd call for a to be denied")
	}
	if !lim.Allow("a", t0.Add(time.Second)) {
		t.Fatalf("expected 1 token replenished after 1s")
	}
	// MaxKeys eviction
	lim.Allow("b", t0.Add(2*time.Second))
	lim.Allow("c", t0.Add(3*time.Second))
	if lim.Len() != 2 {
		t.Fatalf("Len = %d, want 2", lim.Len())
	}
	// IdleTTL eviction
	lim.Allow("d", t0.Add(20*time.Second))
	if lim.Len() != 1 {
		t.Fatalf("expected idle entries evicted, Len = %d", lim.Len())
	}
}

func TestKeyedBreakerTransitionsAndProbeRelease(t *testing.T) {
	br := NewKeyedBreaker[string](BreakerConfig{
		FailureThreshold: 2,
		OpenDuration:     10 * time.Second,
		HalfOpenProbes:   1,
		MaxKeys:          4,
	})
	t0 := time.Unix(2000, 0)
	p, ok := br.Allow("ch1", t0)
	if !ok {
		t.Fatalf("closed breaker should allow")
	}
	p.Failure(t0)
	if br.State("ch1", t0) != StateClosed {
		t.Fatalf("1 failure should remain closed")
	}
	p, ok = br.Allow("ch1", t0)
	if !ok {
		t.Fatalf("closed breaker should allow 2nd call")
	}
	p.Failure(t0)
	if br.State("ch1", t0) != StateOpen {
		t.Fatalf("2 failures should open circuit")
	}
	if _, ok := br.Allow("ch1", t0.Add(5*time.Second)); ok {
		t.Fatalf("open breaker should reject before OpenDuration")
	}

	// After OpenDuration, one half-open probe is allowed; a second concurrent probe is blocked.
	tProbe := t0.Add(10 * time.Second)
	p1, ok := br.Allow("ch1", tProbe)
	if !ok {
		t.Fatalf("expected half-open probe allowed")
	}
	if _, ok := br.Allow("ch1", tProbe); ok {
		t.Fatalf("expected second concurrent half-open probe blocked")
	}

	// Release without Success/Failure (e.g. secret open error or permanent 4xx) must free probe slot!
	p1.Release()
	p1.Release() // idempotent
	if br.State("ch1", tProbe) != StateHalfOpen {
		t.Fatalf("released probe should remain half_open, got %v", br.State("ch1", tProbe))
	}
	p2, ok := br.Allow("ch1", tProbe)
	if !ok {
		t.Fatalf("expected new half-open probe allowed after Release")
	}

	// Probe fails -> re-opens.
	p2.Failure(tProbe)
	p2.Release() // no-op after Failure
	if br.State("ch1", tProbe) != StateOpen {
		t.Fatalf("failed probe should re-open")
	}

	// Probe succeeds -> closes.
	tProbe2 := tProbe.Add(10 * time.Second)
	p3, ok := br.Allow("ch1", tProbe2)
	if !ok {
		t.Fatalf("expected second probe allowed")
	}
	p3.Success()
	p3.Release() // no-op after Success
	if br.State("ch1", tProbe2) != StateClosed {
		t.Fatalf("successful probe should close circuit")
	}
}

func TestRetryDo(t *testing.T) {
	boom := errors.New("temporary")
	tries := 0
	err := Do(context.Background(), Policy{Attempts: 3, Base: time.Millisecond, Max: 5 * time.Millisecond}, func(err error) bool {
		return errors.Is(err, boom)
	}, func() error {
		tries++
		if tries < 3 {
			return boom
		}
		return nil
	})
	if err != nil || tries != 3 {
		t.Fatalf("Do = (%v, tries=%d)", err, tries)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = Do(ctx, Policy{Attempts: 3, Base: time.Second, Max: time.Second}, func(error) bool { return true }, func() error {
		return boom
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
