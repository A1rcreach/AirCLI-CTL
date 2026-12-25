package node

import (
	"testing"
	"time"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
)

func TestWorkLeasePurgeExpiredCleansByKeyIndex(t *testing.T) {
	t.Parallel()
	mgr := newWorkLeaseManager()
	t0 := time.Unix(1_700_000_000, 0).UTC()
	seq := 0
	genID := func() string {
		seq++
		return "lease-" + string(rune('0'+seq))
	}
	if _, err := mgr.IssueOrRefresh("node-a", "job-1", dn.WorkKind("deploy"), t0, genID); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.IssueOrRefresh("node-b", "job-2", dn.WorkKind("restore"), t0, genID); err != nil {
		t.Fatal(err)
	}
	if got := len(mgr.byKey); got != 2 {
		t.Fatalf("byKey len before expiry = %d, want 2", got)
	}
	later := t0.Add(workLeaseTTL + time.Minute)
	if purged := mgr.PurgeExpired(later); purged != 2 {
		t.Fatalf("purged = %d, want 2", purged)
	}
	if got := len(mgr.byKey); got != 0 {
		t.Fatalf("byKey len after PurgeExpired = %d, want 0 (leaked keys)", got)
	}
}
