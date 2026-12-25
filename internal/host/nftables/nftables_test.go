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

func TestCloseCancelsPendingTimerAndRollbackTimeoutBound(t *testing.T) {
	t.Parallel()
	// 1. Close stops an unfired timer so rollback never fires.
	var mu sync.Mutex
	var count int
	mgr := &Manager{
		ConfirmWindow: 40 * time.Millisecond,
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
	mgr.Close()
	wait.Stable(t, "no rollback after Close", func() int {
		mu.Lock()
		defer mu.Unlock()
		return count
	}, 1, 90*time.Millisecond)
	if err := mgr.Apply(context.Background(), []Rule{{Proto: "tcp", Port: 80, Action: "accept"}}, FloorConfig{}); err != ErrClosed {
		t.Fatalf("Apply after Close = %v, want ErrClosed", err)
	}

	// 2. Rollback receives a context with explicit timeout and does not starve Confirm/Close.
	rbStarted := make(chan struct{})
	rbDone := make(chan error, 1)
	mgr2 := &Manager{
		ConfirmWindow:   20 * time.Millisecond,
		RollbackTimeout: 80 * time.Millisecond,
		RunNFT: func(ctx context.Context, script string) error {
			if strings.TrimSpace(script) == "delete table inet airctl" {
				if _, ok := ctx.Deadline(); !ok {
					rbDone <- context.Canceled
					return nil
				}
				close(rbStarted)
				<-ctx.Done()
				rbDone <- ctx.Err()
				return ctx.Err()
			}
			return nil
		},
	}
	defer mgr2.Close()
	if err := mgr2.Apply(context.Background(), []Rule{{Proto: "tcp", Port: 443, Action: "accept"}}, FloorConfig{}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-rbStarted:
	case <-time.After(time.Second):
		t.Fatal("rollback did not start")
	}
	// Confirm must return immediately even while rollback nft is blocked!
	confirmDone := make(chan struct{})
	go func() {
		_ = mgr2.Confirm()
		close(confirmDone)
	}()
	select {
	case <-confirmDone:
	case <-time.After(50 * time.Millisecond):
		t.Fatal("Confirm was starved by slow rollback command")
	}
	select {
	case err := <-rbDone:
		if err != context.DeadlineExceeded {
			t.Fatalf("rollback ctx err = %v, want DeadlineExceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("rollback did not time out")
	}
}
