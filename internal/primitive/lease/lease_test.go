package lease

import (
	"errors"
	"sync"
	"testing"
	"time"
)

type sampleScope struct {
	JobID string
	Kind  string
}

func TestLeaseLifecycleAndOwnership(t *testing.T) {
	now := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	st := NewStore[sampleScope]()

	l, err := st.Issue(Lease[sampleScope]{
		LeaseID:       "lease-1",
		OwnerIdentity: "node-a",
		ExpiresAt:     now.Add(time.Minute),
		Scope:         sampleScope{JobID: "job-1", Kind: "extract"},
	})
	if err != nil || l.State != StatePending {
		t.Fatalf("issue pending: %+v err=%v", l, err)
	}
	// Pending lease cannot pass VerifyOwner.
	if _, err := st.VerifyOwner("lease-1", "node-a", now); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected invalid transition on pending lease, got %v", err)
	}

	l, err = st.Activate("lease-1", now)
	if err != nil || l.State != StateActive {
		t.Fatalf("activate: %+v err=%v", l, err)
	}

	// Wrong owner rejected.
	if _, err := st.VerifyOwner("lease-1", "node-b", now); !errors.Is(err, ErrOwnerMismatch) {
		t.Fatalf("expected owner mismatch, got %v", err)
	}

	// Right owner succeeds.
	got, err := st.VerifyOwner("lease-1", "node-a", now.Add(30*time.Second))
	if err != nil || got.Scope.JobID != "job-1" {
		t.Fatalf("verify owner: %+v err=%v", got, err)
	}

	// Transition Active -> Revoking -> Revoked.
	if _, err := st.BeginRevoke("lease-1", now); err != nil {
		t.Fatalf("begin revoke: %v", err)
	}
	if _, err := st.Revoke("lease-1", now); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	// Terminal state rejects further transitions.
	if _, err := st.Activate("lease-1", now); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected invalid transition from revoked, got %v", err)
	}
}

func TestLeaseExpiryAndConsume(t *testing.T) {
	now := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	st := NewStore[sampleScope]()
	if _, err := st.IssueActive("l-exp", "node-a", now.Add(10*time.Second), sampleScope{JobID: "j1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.VerifyOwner("l-exp", "node-a", now.Add(10*time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected expired, got %v", err)
	}
	if n := st.PurgeExpired(now.Add(10 * time.Second)); n != 1 {
		t.Fatalf("expected 1 purged, got %d", n)
	}

	// Concurrent Consume: only one succeeds.
	if _, err := st.IssueActive("l-once", "node-a", now.Add(time.Minute), sampleScope{JobID: "j2"}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := st.Consume("l-once", "node-a", now); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("expected exactly 1 consume win, got %d", wins)
	}
}

func TestLeaseReconcileHelpers(t *testing.T) {
	now := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	st := NewStore[sampleScope]()
	if _, err := st.IssueActive("l1", "alice", now.Add(10*time.Second), sampleScope{JobID: "j1"}); err != nil {
		t.Fatal(err)
	}
	// Even after wall-clock expiry, ForceTransition allows Active -> Revoking -> Expired.
	if _, err := st.ForceTransition("l1", StateRevoking); err != nil {
		t.Fatalf("ForceTransition to revoking: %v", err)
	}
	if p := st.PendingRevokes(); len(p) != 1 || p[0].LeaseID != "l1" {
		t.Fatalf("PendingRevokes=%+v, want [l1]", p)
	}
	if owned := st.ByOwner("alice", now); len(owned) != 1 || owned[0].LeaseID != "l1" {
		t.Fatalf("ByOwner=%+v, want [l1]", owned)
	}
	if _, err := st.ForceTransition("l1", StateExpired); err != nil {
		t.Fatalf("ForceTransition to expired: %v", err)
	}
	if p := st.PendingRevokes(); len(p) != 0 {
		t.Fatalf("PendingRevokes after terminal=%+v, want empty", p)
	}
}
