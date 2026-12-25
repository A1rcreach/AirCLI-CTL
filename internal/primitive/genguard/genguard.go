// Package genguard provides a monotonic generation guard that serializes state
// transitions and rejects stale asynchronous callbacks (such as delayed rollback
// timers) from earlier generations.
package genguard

import "sync"

// Guard serializes mutations and tracks a strictly monotonic generation counter.
type Guard struct {
	mu      sync.Mutex
	gen     uint64
	pending bool
}

// Advance acquires the guard, executes fn with the candidate next generation,
// and commits the new generation as pending only if fn returns nil.
func (g *Guard) Advance(fn func(nextGen uint64) error) (uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	next := g.gen + 1
	if fn != nil {
		if err := fn(next); err != nil {
			return g.gen, err
		}
	}
	g.gen = next
	g.pending = true
	return next, nil
}

// RunIfCurrent executes fn under the guard only if gen matches the current
// pending generation. It clears the pending flag before returning true.
// Stale generations return false without running fn.
func (g *Guard) RunIfCurrent(gen uint64, fn func()) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.pending || g.gen != gen {
		return false
	}
	g.pending = false
	if fn != nil {
		fn()
	}
	return true
}

// Commit marks the current pending generation as committed and runs fn under
// the guard. Returns false if no generation is pending.
func (g *Guard) Commit(fn func(gen uint64)) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.pending {
		return false
	}
	g.pending = false
	if fn != nil {
		fn(g.gen)
	}
	return true
}

// Generation returns the latest committed/pending generation number.
func (g *Guard) Generation() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gen
}

// Cancel invalidates any pending generation (advancing the generation counter
// so any in-flight asynchronous callback holding an earlier generation will
// observe a mismatch) and runs fn under the guard.
func (g *Guard) Cancel(fn func(gen uint64)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.gen++
	g.pending = false
	if fn != nil {
		fn(g.gen)
	}
}
