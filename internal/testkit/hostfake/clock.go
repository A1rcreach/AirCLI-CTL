package hostfake

import (
	"fmt"
	"sync"
	"time"
)

// Clock is a settable clock. The zero value starts at a fixed instant.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// Start is the instant a zero Clock reports.
var Start = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

// NewClock returns a Clock initialized to t.
func NewClock(t time.Time) *Clock { return &Clock{now: t} }

// Now returns the clock's time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.now.IsZero() {
		c.now = Start
	}
	return c.now
}

// Set moves the clock to t.
func (c *Clock) Set(t time.Time) { c.mu.Lock(); c.now = t; c.mu.Unlock() }

// Advance moves the clock forward by d.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.now.IsZero() {
		c.now = Start
	}
	c.now = c.now.Add(d)
}

// IDs hands out sequential identifiers ("id-000001", …) and tokens.
type IDs struct {
	mu sync.Mutex
	n  int
}

// New returns the next identifier.
func (g *IDs) New() string { return fmt.Sprintf("id-%06d", g.next()) }

// Token returns the next token (64 hex digits, distinct per call).
func (g *IDs) Token() string { return fmt.Sprintf("%064x", g.next()) }

// Secret returns n bytes derived from the next counter value (distinct
// per call).
func (g *IDs) Secret(n int) []byte {
	seed := []byte(fmt.Sprintf("secret-%016x", g.next()))
	b := make([]byte, n)
	for i := range b {
		b[i] = seed[i%len(seed)] ^ byte(i)
	}
	return b
}

func (g *IDs) next() int { g.mu.Lock(); defer g.mu.Unlock(); g.n++; return g.n }
