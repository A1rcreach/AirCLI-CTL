package resilience

import (
	"container/list"
	"sync"
	"sync/atomic"
	"time"
)

// BreakerState is the state of a circuit breaker.
type BreakerState int

const (
	StateClosed BreakerState = iota
	StateHalfOpen
	StateOpen
)

func (s BreakerState) String() string {
	switch s {
	case StateClosed:
		return "closed"
	case StateHalfOpen:
		return "half_open"
	case StateOpen:
		return "open"
	default:
		return "unknown"
	}
}

// BreakerConfig configures a KeyedBreaker.
type BreakerConfig struct {
	// FailureThreshold opens the circuit after this many consecutive failures (default 5).
	FailureThreshold int
	// OpenDuration is how long an open circuit rejects calls before probing (default 30s).
	OpenDuration time.Duration
	// HalfOpenProbes is max concurrent probe attempts in half_open (default 1).
	HalfOpenProbes int
	// MaxKeys caps tracked keys (default 1024).
	MaxKeys int
}

type breakerEntry[K comparable] struct {
	key              K
	state            BreakerState
	failures         int
	openedAt         time.Time
	halfOpenInFlight int
	// generation increments on every Open -> HalfOpen transition so that probes
	// from an earlier half-open round can never settle or release slots that
	// belong to a newer round.
	generation uint64
	elem       *list.Element
}

// BreakerProbe tracks one permitted attempt's lifecycle. Callers should always
// "defer probe.Release()" so that early returns, panics, permanent errors, or
// local failures never leak a half-open probe slot.
type BreakerProbe[K comparable] struct {
	b       *KeyedBreaker[K]
	key     K
	isProbe bool
	gen     uint64
	settled atomic.Bool
}

// Success settles the probe as a success (idempotent).
func (p *BreakerProbe[K]) Success() {
	if p == nil || p.b == nil {
		return
	}
	if p.settled.CompareAndSwap(false, true) {
		p.b.recordSuccess(p.key, p.gen, p.isProbe)
	}
}

// Failure settles the probe as a channel failure (idempotent).
func (p *BreakerProbe[K]) Failure(now time.Time) {
	if p == nil || p.b == nil {
		return
	}
	if p.settled.CompareAndSwap(false, true) {
		p.b.recordFailure(p.key, now, p.gen, p.isProbe)
	}
}

// Release frees a half-open probe slot if neither Success nor Failure was called
// (e.g. local secret open failure, permanent 4xx, cancellation, or panic). Idempotent.
func (p *BreakerProbe[K]) Release() {
	if p == nil || p.b == nil || !p.isProbe {
		return
	}
	if p.settled.CompareAndSwap(false, true) {
		p.b.releaseProbe(p.key, p.gen)
	}
}

// KeyedBreaker is a bounded per-key circuit breaker with half-open probing.
type KeyedBreaker[K comparable] struct {
	mu    sync.Mutex
	cfg   BreakerConfig
	items map[K]*breakerEntry[K]
	lru   *list.List
}

// NewKeyedBreaker creates a bounded per-key circuit breaker.
func NewKeyedBreaker[K comparable](cfg BreakerConfig) *KeyedBreaker[K] {
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = 5
	}
	if cfg.OpenDuration <= 0 {
		cfg.OpenDuration = 30 * time.Second
	}
	if cfg.HalfOpenProbes <= 0 {
		cfg.HalfOpenProbes = 1
	}
	if cfg.MaxKeys <= 0 {
		cfg.MaxKeys = 1024
	}
	return &KeyedBreaker[K]{
		cfg:   cfg,
		items: make(map[K]*breakerEntry[K]),
		lru:   list.New(),
	}
}

// Allow checks whether an attempt for key is allowed at time now, returning an
// idempotent BreakerProbe that callers should settle with Success/Failure and
// guard with "defer probe.Release()".
func (b *KeyedBreaker[K]) Allow(key K, now time.Time) (*BreakerProbe[K], bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	ent := b.getOrCreateLocked(key)
	switch ent.state {
	case StateClosed:
		return &BreakerProbe[K]{b: b, key: key, isProbe: false, gen: ent.generation}, true
	case StateOpen:
		if now.Sub(ent.openedAt) >= b.cfg.OpenDuration {
			ent.state = StateHalfOpen
			ent.generation++
			ent.halfOpenInFlight = 1
			return &BreakerProbe[K]{b: b, key: key, isProbe: true, gen: ent.generation}, true
		}
		return nil, false
	case StateHalfOpen:
		if ent.halfOpenInFlight < b.cfg.HalfOpenProbes {
			ent.halfOpenInFlight++
			return &BreakerProbe[K]{b: b, key: key, isProbe: true, gen: ent.generation}, true
		}
		return nil, false
	default:
		return nil, false
	}
}

// ReleaseProbe returns a half-open probe slot without changing the circuit
// state (allowing subsequent attempts to probe). Prefer BreakerProbe.Release,
// which ignores probes that belong to an earlier half-open round.
func (b *KeyedBreaker[K]) ReleaseProbe(key K) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.releaseProbeLocked(key)
}

func (b *KeyedBreaker[K]) releaseProbe(key K, gen uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if ent, ok := b.items[key]; !ok || ent.generation != gen {
		return
	}
	b.releaseProbeLocked(key)
}

func (b *KeyedBreaker[K]) releaseProbeLocked(key K) {
	ent, ok := b.items[key]
	if !ok {
		return
	}
	if ent.state == StateHalfOpen && ent.halfOpenInFlight > 0 {
		ent.halfOpenInFlight--
	}
}

// RecordSuccess records a successful call for key, closing any half-open circuit.
func (b *KeyedBreaker[K]) RecordSuccess(key K) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.recordSuccessLocked(key)
}

// recordSuccess applies a probe outcome; a half-open probe from an earlier
// round (generation mismatch) is ignored. Closed-state calls are never stale.
func (b *KeyedBreaker[K]) recordSuccess(key K, gen uint64, isProbe bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if isProbe {
		if ent, ok := b.items[key]; !ok || ent.generation != gen {
			return
		}
	}
	b.recordSuccessLocked(key)
}

func (b *KeyedBreaker[K]) recordSuccessLocked(key K) {
	ent, ok := b.items[key]
	if !ok {
		return
	}
	ent.state = StateClosed
	ent.failures = 0
	ent.halfOpenInFlight = 0
	b.lru.MoveToFront(ent.elem)
}

// RecordFailure records a failed call for key at time now.
func (b *KeyedBreaker[K]) RecordFailure(key K, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.recordFailureLocked(key, now)
}

// recordFailure applies a probe failure; a half-open probe from an earlier
// round (generation mismatch) is ignored.
func (b *KeyedBreaker[K]) recordFailure(key K, now time.Time, gen uint64, isProbe bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if isProbe {
		if ent, ok := b.items[key]; !ok || ent.generation != gen {
			return
		}
	}
	b.recordFailureLocked(key, now)
}

func (b *KeyedBreaker[K]) recordFailureLocked(key K, now time.Time) {

	ent := b.getOrCreateLocked(key)
	switch ent.state {
	case StateHalfOpen:
		ent.state = StateOpen
		ent.openedAt = now
		ent.halfOpenInFlight = 0
		ent.failures = b.cfg.FailureThreshold
	case StateClosed:
		ent.failures++
		if ent.failures >= b.cfg.FailureThreshold {
			ent.state = StateOpen
			ent.openedAt = now
		}
	case StateOpen:
		ent.openedAt = now
	}
}

// State returns the current breaker state for key at time now (without mutating).
func (b *KeyedBreaker[K]) State(key K, now time.Time) BreakerState {
	b.mu.Lock()
	defer b.mu.Unlock()

	ent, ok := b.items[key]
	if !ok {
		return StateClosed
	}
	if ent.state == StateOpen && now.Sub(ent.openedAt) >= b.cfg.OpenDuration {
		return StateHalfOpen
	}
	return ent.state
}

// Delete removes state for key (e.g. when a channel is deleted).
func (b *KeyedBreaker[K]) Delete(key K) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if ent, ok := b.items[key]; ok {
		b.lru.Remove(ent.elem)
		delete(b.items, key)
	}
}

func (b *KeyedBreaker[K]) getOrCreateLocked(key K) *breakerEntry[K] {
	if ent, ok := b.items[key]; ok {
		b.lru.MoveToFront(ent.elem)
		return ent
	}
	if len(b.items) >= b.cfg.MaxKeys {
		if back := b.lru.Back(); back != nil {
			old := back.Value.(*breakerEntry[K])
			b.lru.Remove(back)
			delete(b.items, old.key)
		}
	}
	ent := &breakerEntry[K]{key: key, state: StateClosed}
	ent.elem = b.lru.PushFront(ent)
	b.items[key] = ent
	return ent
}
