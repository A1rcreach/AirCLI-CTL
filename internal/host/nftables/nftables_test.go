package nftables

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wait"
)

func TestRenderAndAutoRollback(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var scripts []string
	mgr := &Manager{
		ConfirmWindow: 40 * time.Millisecond,
		RunNFT: func(_ context.Context, script string) error {
			mu.Lock()
			scripts = append(scripts, script)
			mu.Unlock()
			return nil
		},
	}

	rules := []Rule{{Proto: "tcp", Port: 443, Action: "accept"}}
	if err := mgr.Apply(context.Background(), rules, FloorConfig{SSHPort: 22, HubPort: 9443}); err != nil {
		t.Fatal(err)
	}
	wait.EventuallyWithin(t, "apply + auto-rollback scripts", time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(scripts) == 2
	})

	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(scripts[0], "tcp dport 443 accept") || !strings.Contains(scripts[0], "tcp dport 9443 accept") {
		t.Fatalf("unexpected apply script:\n%s", scripts[0])
	}
	if !strings.Contains(scripts[1], "delete table inet airctl") {
		t.Fatalf("unexpected rollback script:\n%s", scripts[1])
	}
}

func TestConfirmPreventsRollback(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var count int
	mgr := &Manager{
		ConfirmWindow: 50 * time.Millisecond,
		RunNFT: func(context.Context, string) error {
			mu.Lock()
			count++
			mu.Unlock()
			return nil
		},
	}
	if err := mgr.Apply(context.Background(), []Rule{{Proto: "tcp", Port: 80, Action: "accept"}}, FloorConfig{}); err != nil {
		t.Fatal(err)
	}
	if !mgr.Confirm() {
		t.Fatal("Confirm returned false")
	}
	// Observe past the confirm window: count must stay at the single apply.
	wait.Stable(t, "no rollback after Confirm", func() int {
		mu.Lock()
		defer mu.Unlock()
		return count
	}, 1, 90*time.Millisecond)
}
