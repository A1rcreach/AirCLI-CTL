package node

import "testing"

func TestNextGeneration(t *testing.T) {
	if err := NextGeneration(3, 4); err != nil {
		t.Fatal(err)
	}
	if err := NextGeneration(3, 3); err == nil {
		t.Fatal("expected stale")
	}
	if err := NextGeneration(3, 2); err == nil {
		t.Fatal("expected stale")
	}
}

func TestTokenUsable(t *testing.T) {
	tok := JoinToken{UsesLeft: 1, ExpiresAt: 100}
	if err := TokenUsable(tok, 50); err != nil {
		t.Fatal(err)
	}
	if err := TokenUsable(tok, 100); err == nil {
		t.Fatal("expected expired")
	}
	tok.RevokedAt = 1
	if err := TokenUsable(tok, 50); err == nil {
		t.Fatal("expected revoked")
	}
}

func TestValidateName(t *testing.T) {
	if err := ValidateName("edge-1"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateName(""); err == nil {
		t.Fatal("empty")
	}
	if err := ValidateName("bad name"); err == nil {
		t.Fatal("space")
	}
}

func TestMarkOffline(t *testing.T) {
	n := &Node{Status: StatusOnline, OfflineAfter: 10}
	MarkOffline(n, 10)
	if n.Status != StatusOffline {
		t.Fatalf("got %s", n.Status)
	}
}

func TestPortable(t *testing.T) {
	if !ValidPortable("role_template") || ValidPortable("service") {
		t.Fatal("portable kinds")
	}
}

func TestRequireRestoreRemaps(t *testing.T) {
	if err := RequireRestoreRemaps(nil); err == nil {
		t.Fatal("expected error")
	}
	if err := RequireRestoreRemaps([]RestoreRemap{{RunAsUser: "a"}}); err == nil {
		t.Fatal("need group")
	}
	if err := RequireRestoreRemaps([]RestoreRemap{{RunAsUser: "a", RunAsGroup: "g", PathFrom: "/x"}}); err == nil {
		t.Fatal("need path_to")
	}
	if err := RequireRestoreRemaps([]RestoreRemap{{RunAsUser: "a", RunAsGroup: "g"}}); err != nil {
		t.Fatal(err)
	}
}

func TestAllTargetsApplied(t *testing.T) {
	tg := []string{"a", "b"}
	if AllTargetsApplied(tg, nil) {
		t.Fatal("empty")
	}
	r := []TargetResult{{NodeID: "a", Phase: TargetApplied}, {NodeID: "b", Phase: TargetPending}}
	if AllTargetsApplied(tg, r) {
		t.Fatal("b pending")
	}
	r[1].Phase = TargetApplied
	if !AllTargetsApplied(tg, r) {
		t.Fatal("want all")
	}
}
