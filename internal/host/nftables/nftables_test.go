package nftables

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRenderAndAutoRollback(t *testing.T) {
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
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(scripts) != 2 {
		t.Fatalf("expected apply + rollback, got %d scripts", len(scripts))
	}
	if !strings.Contains(scripts[0], "tcp dport 443 accept") || !strings.Contains(scripts[0], "tcp dport 9443 accept") {
		t.Fatalf("unexpected apply script:\n%s", scripts[0])
	}
	if !strings.Contains(scripts[1], "delete table inet airctl") {
		t.Fatalf("unexpected rollback script:\n%s", scripts[1])
	}
}

func TestConfirmPreventsRollback(t *testing.T) {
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
	time.Sleep(90 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if count != 1 {
		t.Fatalf("expected only 1 apply after Confirm, got %d", count)
	}
}
