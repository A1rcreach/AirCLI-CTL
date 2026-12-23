package backup

import (
	"slices"
	"testing"
)

func TestResolveRunTransitionAndValidVerifyPredecessors(t *testing.T) {
	// Every RunEvent resolves to non-empty non-terminal predecessors.
	for _, ev := range []RunEvent{EventStart, EventSucceed, EventFail, EventCancel, EventInterrupt, EventSkip} {
		tr, err := ResolveRunTransition(ev)
		if err != nil {
			t.Fatalf("ResolveRunTransition(%s) error: %v", ev, err)
		}
		if len(tr.From) == 0 {
			t.Fatalf("ResolveRunTransition(%s) returned empty predecessors", ev)
		}
		for _, from := range tr.From {
			if IsTerminalRunState(from) {
				t.Fatalf("ResolveRunTransition(%s) includes terminal predecessor %s", ev, from)
			}
		}
	}
	if _, err := ResolveRunTransition(RunEvent("bogus")); err == nil {
		t.Fatal("expected error for unknown RunEvent")
	}

	// VerifyRestore must only allow VerifyIntegrity and VerifyRestore predecessors.
	preds, err := ValidVerifyPredecessors(VerifyRestore)
	if err != nil {
		t.Fatalf("ValidVerifyPredecessors(VerifyRestore) error: %v", err)
	}
	if slices.Contains(preds, VerifyUnverified) || slices.Contains(preds, VerifyFailed) {
		t.Fatalf("VerifyRestore predecessors must not include unverified/verify_failed: %v", preds)
	}
	if !slices.Contains(preds, VerifyIntegrity) || !slices.Contains(preds, VerifyRestore) {
		t.Fatalf("VerifyRestore predecessors missing expected states: %v", preds)
	}
	if _, err := ValidVerifyPredecessors(VerifyUnverified); err == nil {
		t.Fatal("expected error for VerifyUnverified target state")
	}
}
