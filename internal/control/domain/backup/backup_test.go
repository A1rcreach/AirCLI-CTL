package backup

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

func TestTransitionRun(t *testing.T) {
	valid := []struct {
		from RunState
		ev   RunEvent
		want RunState
	}{
		{RunPending, EventStart, RunRunning},
		{RunPending, EventCancel, RunCancelled},
		{RunPending, EventSkip, RunSkipped},
		{RunPending, EventInterrupt, RunInterrupted},
		{RunRunning, EventSucceed, RunSucceeded},
		{RunRunning, EventFail, RunFailed},
		{RunRunning, EventCancel, RunCancelled},
		{RunRunning, EventInterrupt, RunInterrupted},
	}
	for _, tc := range valid {
		got, err := TransitionRun(tc.from, tc.ev)
		if err != nil || got != tc.want {
			t.Fatalf("TransitionRun(%s, %s) = (%s, %v), want (%s, nil)", tc.from, tc.ev, got, err, tc.want)
		}
	}
	terminals := []RunState{RunSucceeded, RunFailed, RunCancelled, RunInterrupted, RunSkipped}
	events := []RunEvent{EventStart, EventSucceed, EventFail, EventCancel, EventInterrupt, EventSkip}
	for _, term := range terminals {
		if !IsTerminalRunState(term) {
			t.Fatalf("%s should be terminal", term)
		}
		for _, ev := range events {
			if _, err := TransitionRun(term, ev); err == nil {
				t.Fatalf("terminal state %s accepted event %s", term, ev)
			}
		}
	}
}

func TestValidateTargetSharing(t *testing.T) {
	if err := ValidateTargetSharing(TransferDirect, SourceHubControl, []SourceKind{SourceServiceDocker}); err == nil {
		t.Fatal("expected conflict for hub_control sharing direct target with service_docker")
	}
	if err := ValidateTargetSharing(TransferDirect, SourceServiceDocker, []SourceKind{SourceHubControl}); err == nil {
		t.Fatal("expected conflict for direct service_docker sharing target with hub_control")
	}
	if err := ValidateTargetSharing(TransferHubRelay, SourceHubControl, []SourceKind{SourceServiceDocker}); err != nil {
		t.Fatalf("hub_relay sharing should be allowed: %v", err)
	}
}

type fakeItem struct {
	id       string
	at       time.Time
	verified bool
	pinned   bool
}

func (f fakeItem) RetentionID() string      { return f.id }
func (f fakeItem) CreatedAtTime() time.Time { return f.at }
func (f fakeItem) Verified() bool           { return f.verified }
func (f fakeItem) IsPinned() bool           { return f.pinned }

func TestRetentionProperties(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, loc)

	// Deterministic pseudo-random generator (no math/rand import per archtest).
	var seed uint64 = 0x9e3779b97f4a7c15
	next := func() uint64 {
		seed ^= seed << 13
		seed ^= seed >> 7
		seed ^= seed << 17
		return seed
	}

	for trial := 0; trial < 100; trial++ {
		n := int(next()%35) + 1
		items := make([]fakeItem, n)
		for i := 0; i < n; i++ {
			ageHours := int(next() % (24 * 400))
			items[i] = fakeItem{
				id:       fmt.Sprintf("snap-%02d-%02d", trial, i),
				at:       now.Add(-time.Duration(ageHours) * time.Hour),
				verified: next()%5 == 0,
				pinned:   next()%7 == 0,
			}
		}
		pol := RetentionPolicy{
			KeepLast:   int(next()%4) + 1,
			Hourly:     int(next() % 5),
			Daily:      int(next() % 5),
			Weekly:     int(next() % 4),
			Monthly:    int(next() % 4),
			Yearly:     int(next() % 2),
			MaxAgeDays: int(next() % 30),
			MinKeep:    int(next()%3) + 1,
		}

		dec, err := Evaluate(items, now, pol, loc)
		if err != nil {
			t.Fatalf("trial %d: %v", trial, err)
		}

		// Invariant 1: Keep and Delete partition items.
		if len(dec.Keep)+len(dec.Delete) != len(items) {
			t.Fatalf("trial %d: partition mismatch %d+%d != %d", trial, len(dec.Keep), len(dec.Delete), len(items))
		}
		seen := make(map[string]bool, len(items))
		for _, k := range dec.Keep {
			if seen[k.id] {
				t.Fatalf("trial %d: duplicate kept %s", trial, k.id)
			}
			seen[k.id] = true
		}
		for _, d := range dec.Delete {
			if seen[d.id] {
				t.Fatalf("trial %d: item %s in both keep and delete", trial, d.id)
			}
			seen[d.id] = true
			if d.pinned {
				t.Fatalf("trial %d: pinned item %s deleted", trial, d.id)
			}
			if d.id == dec.Anchor {
				t.Fatalf("trial %d: verified anchor %s deleted", trial, d.id)
			}
		}

		// Invariant 2: MinKeep floor.
		wantMin := min(pol.MinKeep, len(items))
		if len(dec.Keep) < wantMin {
			t.Fatalf("trial %d: kept %d < minKeep %d", trial, len(dec.Keep), wantMin)
		}

		// Invariant 3: Order independence (reversed input yields identical sets).
		rev := append([]fakeItem(nil), items...)
		slices.Reverse(rev)
		decRev, err := Evaluate(rev, now, pol, loc)
		if err != nil {
			t.Fatalf("trial %d rev: %v", trial, err)
		}
		if len(decRev.Keep) != len(dec.Keep) || decRev.Anchor != dec.Anchor {
			t.Fatalf("trial %d: order-dependent result", trial)
		}
		for i := range dec.Keep {
			if dec.Keep[i].id != decRev.Keep[i].id {
				t.Fatalf("trial %d: keep order/set differs at %d", trial, i)
			}
		}

		// Invariant 4: Idempotence (re-evaluating Keep deletes nothing).
		dec2, err := Evaluate(dec.Keep, now, pol, loc)
		if err != nil {
			t.Fatalf("trial %d idempotence: %v", trial, err)
		}
		if len(dec2.Delete) != 0 {
			t.Fatalf("trial %d: not idempotent, second pass deleted %d items", trial, len(dec2.Delete))
		}
	}
}

func TestRetentionMaxAgeDaysSemantics(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	items := []Snapshot{
		{ID: "newest", CreatedAt: now.Add(-1 * time.Hour).Unix()},
		{ID: "young-5d", CreatedAt: now.Add(-5 * 24 * time.Hour).Unix()},
		{ID: "young-29d", CreatedAt: now.Add(-29 * 24 * time.Hour).Unix()},
		{ID: "old-35d", CreatedAt: now.Add(-35 * 24 * time.Hour).Unix()},
		{ID: "old-60d", CreatedAt: now.Add(-60 * 24 * time.Hour).Unix()},
	}
	// KeepLast=1, MaxAgeDays=30: snapshots within 30 days are retained; snapshots > 30 days outside KeepLast/GFS are deleted.
	dec, err := Evaluate(items, now, RetentionPolicy{KeepLast: 1, MaxAgeDays: 30, MinKeep: 1}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	kept := map[string]bool{}
	for _, s := range dec.Keep {
		kept[s.ID] = true
	}
	for _, wantKept := range []string{"newest", "young-5d", "young-29d"} {
		if !kept[wantKept] {
			t.Fatalf("expected %s to be kept, decision=%+v", wantKept, dec)
		}
	}
	if len(dec.Delete) != 2 {
		t.Fatalf("expected 2 old snapshots deleted, got %+v", dec.Delete)
	}
}

func TestSharedCrossRepoRetentionVectors(t *testing.T) {
	type item struct {
		ID           string `json:"id"`
		CreatedAtUTC string `json:"createdAtUTC"`
	}
	type vector struct {
		Name       string          `json:"name"`
		Policy     RetentionPolicy `json:"policy"`
		Items      []item          `json:"items"`
		WantKeep   []string        `json:"wantKeep"`
		WantDelete []string        `json:"wantDelete"`
	}
	type fixtureFile struct {
		Version int      `json:"version"`
		NowUTC  string   `json:"nowUTC"`
		TZ      string   `json:"tz"`
		Vectors []vector `json:"vectors"`
	}

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	fixturePath := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "..", "testdata", "cross-repo", "retention-evaluate-vectors.json"))
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read shared fixture %s: %v", fixturePath, err)
	}
	var fix fixtureFile
	if err := json.Unmarshal(raw, &fix); err != nil {
		t.Fatalf("parse shared fixture: %v", err)
	}
	if fix.Version != 1 {
		t.Fatalf("unsupported fixture version %d", fix.Version)
	}
	loc, err := time.LoadLocation(fix.TZ)
	if err != nil {
		t.Fatal(err)
	}
	now, err := time.Parse(time.RFC3339, fix.NowUTC)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range fix.Vectors {
		t.Run(tc.Name, func(t *testing.T) {
			items := make([]Snapshot, 0, len(tc.Items))
			for _, it := range tc.Items {
				at, err := time.Parse(time.RFC3339, it.CreatedAtUTC)
				if err != nil {
					t.Fatalf("parse createdAtUTC %s: %v", it.ID, err)
				}
				items = append(items, Snapshot{ID: it.ID, CreatedAt: at.Unix()})
			}
			dec, err := Evaluate(items, now, tc.Policy, loc)
			if err != nil {
				t.Fatal(err)
			}
			kept := map[string]bool{}
			for _, s := range dec.Keep {
				kept[s.ID] = true
			}
			for _, id := range tc.WantKeep {
				if !kept[id] {
					t.Fatalf("expected %s kept, decision=%+v", id, dec)
				}
			}
			deleted := map[string]bool{}
			for _, s := range dec.Delete {
				deleted[s.ID] = true
			}
			for _, id := range tc.WantDelete {
				if !deleted[id] {
					t.Fatalf("expected %s deleted, decision=%+v", id, dec)
				}
			}
			if len(dec.Delete) != len(tc.WantDelete) {
				t.Fatalf("want %d deletes, got %d (%+v)", len(tc.WantDelete), len(dec.Delete), dec.Delete)
			}
		})
	}
}

func TestValidateFilesystemNodeOwnership(t *testing.T) {
	t.Parallel()
	base := Target{
		Name: "fs", Kind: TargetFilesystem,
		ConfigJSON:        `{"path":"/var/backups","prefix":"p"}`,
		NetworkScope:      NetworkPrivateAllowed,
		ConditionalCreate: ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
	}
	spoke := "spoke-1"

	directNoNode := base
	directNoNode.TransferMode = TransferDirect
	if err := ValidateTarget(directNoNode); err == nil {
		t.Fatal("filesystem direct without node_id must fail")
	}

	directWithNode := base
	directWithNode.TransferMode = TransferDirect
	directWithNode.NodeID = &spoke
	if err := ValidateTarget(directWithNode); err != nil {
		t.Fatalf("filesystem direct with node_id: %v", err)
	}

	relayWithNode := base
	relayWithNode.TransferMode = TransferHubRelay
	relayWithNode.NodeID = &spoke
	if err := ValidateTarget(relayWithNode); err == nil {
		t.Fatal("filesystem hub_relay with node_id must fail")
	}

	relayNoNode := base
	relayNoNode.TransferMode = TransferHubRelay
	if err := ValidateTarget(relayNoNode); err != nil {
		t.Fatalf("filesystem hub_relay without node_id: %v", err)
	}
}

func TestValidatePolicyTargetOwnership(t *testing.T) {
	t.Parallel()
	spokeA, spokeB := "spoke-a", "spoke-b"
	tgDirect := Target{
		Name: "fs-a", Kind: TargetFilesystem, NodeID: &spokeA,
		ConfigJSON: `{"path":"/mnt/bk"}`, TransferMode: TransferDirect,
		NetworkScope: NetworkPrivateAllowed, ConditionalCreate: ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
	}
	if err := ValidatePolicyTargetOwnership(Policy{SourceKind: SourceHubControl}, tgDirect); err == nil {
		t.Fatal("policy without node_id must not bind to filesystem direct target")
	}
	if err := ValidatePolicyTargetOwnership(Policy{SourceKind: SourceServiceDocker, NodeID: &spokeB}, tgDirect); err == nil {
		t.Fatal("mismatched spoke node_id must fail")
	}
	if err := ValidatePolicyTargetOwnership(Policy{SourceKind: SourceServiceDocker, NodeID: &spokeA}, tgDirect); err != nil {
		t.Fatalf("matching spoke node_id should pass: %v", err)
	}
}
