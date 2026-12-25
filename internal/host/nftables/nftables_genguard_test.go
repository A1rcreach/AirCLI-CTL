package nftables

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestManagerGenerationGuardPreventsStaleRollback(t *testing.T) {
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
	m.ConfirmWindow = 300 * time.Millisecond
	if err := m.Apply(context.Background(), rules, floor); err != nil {
		t.Fatal(err)
	}

	// Wait past gen 1's 40ms window, still well before gen 2's 300ms window.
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
	m := &Manager{
		ConfirmWindow: 15 * time.Millisecond,
		RunNFT:        func(context.Context, string) error { return nil },
	}
	rules := []Rule{{Proto: "tcp", Port: 8443, Action: "accept"}}
	floor := FloorConfig{SSHPort: 22}

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = m.Apply(context.Background(), rules, floor)
			if i%2 == 0 {
				m.Confirm()
			}
		}(i)
	}
	wg.Wait()
	time.Sleep(40 * time.Millisecond)
	m.Confirm()
}
