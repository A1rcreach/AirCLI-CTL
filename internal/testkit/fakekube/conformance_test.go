package fakekube

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestExpireWatchesNoDeadlockWhenBufferFull verifies that ExpireWatches never
// deadlocks while holding s.mu even when a watch's channel buffer is saturated
// and concurrent workload updates are running.
func TestExpireWatchesNoDeadlockWhenBufferFull(t *testing.T) {
	s, err := Serve(filepath.Join(t.TempDir(), "kubeconfig"), State{
		Workloads: []Workload{{Kind: "deployment", Namespace: "default", Name: "api", Replicas: 1, Image: "api:1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Register a watch channel whose 64-slot buffer is intentionally not drained.
	c := make(chan watchEvent, 64)
	s.mu.Lock()
	s.watches = append(s.watches, c)
	s.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 100 {
			s.Update("deployment", "default", "api", func(w *Workload) {
				w.Replicas = (i % 3) + 1
			})
		}
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		s.ExpireWatches()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("ExpireWatches deadlocked on full watch buffer")
	}
	if got := s.Watches(); got != 0 {
		t.Fatalf("Watches() after ExpireWatches = %d, want 0", got)
	}
	// Channel must be closed after draining buffered events.
	for range c {
	}
}
