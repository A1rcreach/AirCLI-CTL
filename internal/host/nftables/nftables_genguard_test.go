package nftables

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestManagerGenerationGuardPreventsStaleRollback(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var applied []string

	m := &Manager{
		ConfirmWindow: 40 * time.Millisecond,
		RunNFT: func(_ context.Context, script string) error {
			mu.Lock()
			applied = append(applied, script)
			mu.Unlock()
			return nil
		},
	}

	rules := []Rule{{Proto: "tcp", Port: 443, Action: "accept"}}
	floor := FloorConfig{SSHPort: 22}

	// Gen 1: arms a 40ms rollback timer.
	if err := m.Apply(context.Background(), rules, floor); err != nil {
		t.Fatal(err)
	}
	// Gen 2: re-applies the EXACT same rules with a longer confirm window.
	// With string-based pending comparison, gen 1's timer would have mistakenly
	// matched gen 2; GenerationGuard must ignore gen 1's stale timer.
	m.ConfirmWindow = 500 * time.Millisecond
	if err := m.Apply(context.Background(), rules, floor); err != nil {
		t.Fatal(err)
	}

	// Wait past gen 1's 40ms window, still well before gen 2's 500ms window.
	time.Sleep(100 * time.Millisecond)

	if !m.Confirm() {
		t.Fatal("expected gen 2 to still be pending and confirmable")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(applied) != 2 || m.rollbacked != 0 {
		t.Fatalf("stale gen 1 timer unexpectedly rolled back gen 2: applied=%d rollbacked=%d", len(applied), m.rollbacked)
	}
}

func TestManagerConcurrentApplyConfirmRace(t *testing.T) {
	t.Parallel()
	var applyCalls atomic.Int64
	m := &Manager{
		ConfirmWindow: 15 * time.Millisecond,
		RunNFT: func(context.Context, string) error {
			applyCalls.Add(1)
			return nil
		},
	}
	rules := []Rule{{Proto: "tcp", Port: 8443, Action: "accept"}}
	floor := FloorConfig{SSHPort: 22}

	errCh := make(chan error, 8)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := m.Apply(context.Background(), rules, floor); err != nil {
				errCh <- err
				return
			}
			if i%2 == 0 {
				m.Confirm()
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Apply failed: %v", err)
	}
	// Every concurrent Apply must have run; at least 8 RunNFT invocations (plus any timer rollbacks).
	if got := applyCalls.Load(); got < 8 {
		t.Fatalf("RunNFT calls = %d, want >= 8", got)
	}
	// Final Apply + immediate Confirm must converge cleanly without stale timer interference.
	m.ConfirmWindow = 200 * time.Millisecond
	if err := m.Apply(context.Background(), rules, floor); err != nil {
		t.Fatalf("final Apply: %v", err)
	}
	if !m.Confirm() {
		t.Fatal("final Apply must be confirmable")
	}
}
