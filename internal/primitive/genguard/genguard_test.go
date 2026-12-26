package genguard

import (
	"errors"
	"sync"
	"testing"
)

func TestGuardGenerationAndStaleCallback(t *testing.T) {
	var g Guard
	g1, err := g.Advance(nil)
	if err != nil || g1 != 1 {
		t.Fatalf("advance 1: g=%d err=%v", g1, err)
	}
	// Failed advance does not bump generation.
	if _, err := g.Advance(func(uint64) error { return errors.New("boom") }); err == nil {
		t.Fatal("expected error")
	}
	if g.Generation() != 1 {
		t.Fatalf("generation should stay 1, got %d", g.Generation())
	}
	g2, err := g.Advance(nil)
	if err != nil || g2 != 2 {
		t.Fatalf("advance 2: g=%d err=%v", g2, err)
	}
	// Stale callback for g1 must not run.
	ran := false
	if g.RunIfCurrent(g1, func() { ran = true }) || ran {
		t.Fatal("stale generation 1 should not run")
	}
	// Current generation g2 runs once.
	if !g.RunIfCurrent(g2, func() { ran = true }) || !ran {
		t.Fatal("current generation 2 should run")
	}
	// Second run for g2 is ignored because pending was cleared.
	if g.RunIfCurrent(g2, func() { t.Fatal("should not run twice") }) {
		t.Fatal("second RunIfCurrent should return false")
	}
}

func TestGuardConcurrentRace(t *testing.T) {
	var g Guard
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			gen, err := g.Advance(nil)
			if err != nil {
				return
			}
			if i%2 == 0 {
				g.Commit(nil)
			} else {
				g.RunIfCurrent(gen, func() {})
			}
		}(i)
	}
	wg.Wait()
	if g.Generation() != 16 {
		t.Fatalf("expected 16 generations, got %d", g.Generation())
	}
}
