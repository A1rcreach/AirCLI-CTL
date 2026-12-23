package resilience

import (
	"container/list"
	"sync"
	"time"
)

// LimiterConfig configures a KeyedLimiter.
type LimiterConfig struct {
	// Rate is tokens replenished per second.
	Rate float64
	// Burst is the maximum token capacity per key (>= 1).
	Burst int
	// MaxKeys caps tracked keys (evicts least-recently-used when exceeded; default 1024).
	MaxKeys int
	// IdleTTL evicts entries idle longer than IdleTTL when > 0.
	IdleTTL time.Duration
}

type bucketEntry[K comparable] struct {
	key      K
	tokens   float64
	lastTick time.Time
	lastSeen time.Time
	elem     *list.Element
}

// KeyedLimiter is a concurrency-safe, bounded per-key token-bucket rate limiter.
type KeyedLimiter[K comparable] struct {
	mu    sync.Mutex
	cfg   LimiterConfig
	items map[K]*bucketEntry[K]
	lru   *list.List
}

// NewKeyedLimiter creates a bounded per-key rate limiter.
func NewKeyedLimiter[K comparable](cfg LimiterConfig) *KeyedLimiter[K] {
	if cfg.Burst <= 0 {
		cfg.Burst = 1
	}
	if cfg.MaxKeys <= 0 {
		cfg.MaxKeys = 1024
	}
	return &KeyedLimiter[K]{
		cfg:   cfg,
		items: make(map[K]*bucketEntry[K]),
		lru:   list.New(),
	}
}

// Allow consumes one token for key at time now and reports whether the call is permitted.
func (l *KeyedLimiter[K]) Allow(key K, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.evictIdleLocked(now)

	ent, ok := l.items[key]
	if !ok {
		if len(l.items) >= l.cfg.MaxKeys {
			l.evictOldestLocked()
		}
		ent = &bucketEntry[K]{
			key:      key,
			tokens:   float64(l.cfg.Burst),
			lastTick: now,
			lastSeen: now,
		}
		ent.elem = l.lru.PushFront(ent)
		l.items[key] = ent
	} else {
		if elapsed := now.Sub(ent.lastTick).Seconds(); elapsed > 0 && l.cfg.Rate > 0 {
			ent.tokens = min(float64(l.cfg.Burst), ent.tokens+elapsed*l.cfg.Rate)
			ent.lastTick = now
		}
		ent.lastSeen = now
		l.lru.MoveToFront(ent.elem)
	}

	if ent.tokens < 1.0 {
		return false
	}
	ent.tokens -= 1.0
	return true
}

// Len returns the number of keys currently tracked.
func (l *KeyedLimiter[K]) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.items)
}

func (l *KeyedLimiter[K]) evictIdleLocked(now time.Time) {
	if l.cfg.IdleTTL <= 0 {
		return
	}
	for {
		back := l.lru.Back()
		if back == nil {
			return
		}
		ent := back.Value.(*bucketEntry[K])
		if now.Sub(ent.lastSeen) <= l.cfg.IdleTTL {
			return
		}
		l.lru.Remove(back)
		delete(l.items, ent.key)
	}
}

func (l *KeyedLimiter[K]) evictOldestLocked() {
	back := l.lru.Back()
	if back == nil {
		return
	}
	ent := back.Value.(*bucketEntry[K])
	l.lru.Remove(back)
	delete(l.items, ent.key)
}
