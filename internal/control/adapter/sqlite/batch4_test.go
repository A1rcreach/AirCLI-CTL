package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func TestSQLiteBackupChainAnchorAndNotifyRepeats(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	db, err := Open(filepath.Join(dir, "ctl.db"), "mk-1")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.Write(ctx, func(tx port.Tx) error {
		if err := tx.InsertBackupTarget(dbackup.Target{
			ID: "tg-1", Name: "t1", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
			TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
			ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
			Enabled: true, ProbeState: dbackup.ProbePassed, CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
		}); err != nil {
			return err
		}
		if err := tx.InsertBackupPolicy(dbackup.Policy{
			ID: "p-1", Name: "pol-1", SourceKind: dbackup.SourceHubControl, SourceSpecJSON: "{}", TargetID: "tg-1",
			ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
			RetentionJSON: `{"keep_last":2,"min_keep":1}`, RestoreDrillDays: 30, FailureAlertThreshold: 2,
			Enabled: true, CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
		}); err != nil {
			return err
		}
		return tx.UpdateBackupPolicyChainAnchor("p-1", "anchor-sha-123", 20)
	}); err != nil {
		t.Fatalf("backup chain anchor write: %v", err)
	}

	var gotPol dbackup.Policy
	if err := db.Read(ctx, func(tx port.Tx) error {
		var ok bool
		var err error
		gotPol, ok, err = tx.GetBackupPolicy("p-1")
		if err != nil || !ok {
			t.Fatalf("GetBackupPolicy ok=%v err=%v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if gotPol.ChainAnchorSHA256 != "anchor-sha-123" {
		t.Fatalf("ChainAnchorSHA256 = %q, want anchor-sha-123", gotPol.ChainAnchorSHA256)
	}

	if err := db.Write(ctx, func(tx port.Tx) error {
		if _, err := tx.UpsertGroup("grp-repeat", 100, 300, 100); err != nil {
			return err
		}
		return tx.MarkGroupSent("grp-repeat", 100)
	}); err != nil {
		t.Fatalf("setup repeat group: %v", err)
	}

	if err := db.Read(ctx, func(tx port.Tx) error {
		due, err := tx.ListDueRepeats(399, 0, "", 10)
		if err != nil {
			return err
		}
		if len(due) != 0 {
			t.Fatalf("expected 0 due repeats at t=399, got %d", len(due))
		}
		due, err = tx.ListDueRepeats(400, 0, "", 10)
		if err != nil {
			return err
		}
		if len(due) != 1 || due[0].GroupKey != "grp-repeat" {
			t.Fatalf("expected grp-repeat due at t=400, got %+v", due)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := db.Write(ctx, func(tx port.Tx) error {
		ok1, err := tx.ClaimGroupRepeat("grp-repeat", 100, 400)
		if err != nil || !ok1 {
			t.Fatalf("first ClaimGroupRepeat ok=%v err=%v", ok1, err)
		}
		ok2, err := tx.ClaimGroupRepeat("grp-repeat", 100, 400)
		if err != nil || ok2 {
			t.Fatalf("second ClaimGroupRepeat should fail CAS: ok=%v err=%v", ok2, err)
		}
		return tx.ResolveEmptyGroup("grp-repeat", 405)
	}); err != nil {
		t.Fatal(err)
	}

	if err := db.Read(ctx, func(tx port.Tx) error {
		due, err := tx.ListDueRepeats(9999, 0, "", 10)
		if err != nil {
			return err
		}
		if len(due) != 0 {
			t.Fatalf("expected 0 due repeats after ResolveEmptyGroup, got %d", len(due))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteListActiveBackupRunsAndClearTombstone(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	db, err := Open(filepath.Join(dir, "ctl.db"), "mk-1")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	if err := db.Write(ctx, func(tx port.Tx) error {
		if err := tx.InsertBackupTarget(dbackup.Target{
			ID: "tg-1", Name: "t1", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
			TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
			ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
			ProbeState: dbackup.ProbeUnprobed, Enabled: true, CreatedAt: 100, UpdatedAt: 100,
		}); err != nil {
			return err
		}
		if err := tx.InsertBackupPolicy(dbackup.Policy{
			ID: "pol-1", Name: "p1", SourceKind: dbackup.SourceHubControl, SourceSpecJSON: `{}`,
			TargetID: "tg-1", ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
			RetentionJSON: `{"keep_last":3,"min_keep":1}`, FailureAlertThreshold: 1, Enabled: true,
			CreatedAt: 100, UpdatedAt: 100,
		}); err != nil {
			return err
		}
		pid := "pol-1"
		// Insert 1 old active running run + 210 newer succeeded runs.
		if err := tx.InsertBackupRun(dbackup.Run{
			ID: "run-active", PolicyID: &pid, PolicyName: "p1", TriggerKind: dbackup.TriggerManual,
			State: dbackup.RunRunning, LeaseToken: "tok-a", CreatedAt: 100,
		}); err != nil {
			return err
		}
		for i := range 210 {
			if err := tx.InsertBackupRun(dbackup.Run{
				ID:       "run-done-" + string(rune('a'+i/26)) + string(rune('a'+i%26)),
				PolicyID: &pid, PolicyName: "p1", TriggerKind: dbackup.TriggerScheduled,
				State: dbackup.RunSucceeded, LeaseToken: "tok-d", CreatedAt: int64(200 + i),
			}); err != nil {
				return err
			}
		}
		if err := tx.InsertBackupSnapshot(dbackup.Snapshot{
			ID: "snap-1", PolicyID: "pol-1", TargetID: "tg-1", RunID: "run-active",
			ObjectKey: "k.acbk", ManifestKey: "k.manifest.json", ManifestSHA256: "msha",
			PrevManifestSHA256: "genesis", CiphertextSHA256: "csha", CiphertextBytes: 64,
			EnvelopeKind: dbackup.EnvelopeTargetKey, VerifyState: dbackup.VerifyUnverified,
			CreatedAt: 150,
		}); err != nil {
			return err
		}
		return tx.MarkBackupSnapshotDeleted("snap-1", 160, "k.tombstone.json")
	}); err != nil {
		t.Fatalf("setup: %v", err)
	}

	if err := db.Read(ctx, func(tx port.Tx) error {
		active, err := tx.ListActiveBackupRuns()
		if err != nil {
			return err
		}
		if len(active) != 1 || active[0].ID != "run-active" {
			t.Fatalf("ListActiveBackupRuns = %+v, want [run-active]", active)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := db.Write(ctx, func(tx port.Tx) error {
		return tx.ClearBackupSnapshotTombstone("snap-1")
	}); err != nil {
		t.Fatalf("ClearBackupSnapshotTombstone: %v", err)
	}

	if err := db.Read(ctx, func(tx port.Tx) error {
		s, ok, err := tx.GetBackupSnapshot("snap-1")
		if err != nil || !ok {
			t.Fatalf("GetBackupSnapshot ok=%v err=%v", ok, err)
		}
		if s.TombstoneKey != nil {
			t.Fatalf("expected TombstoneKey nil after clear, got %q", *s.TombstoneKey)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteListDueRepeatsCursorPaginationAndUpdateInterval(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	db, err := Open(filepath.Join(dir, "ctl.db"), "mk-1")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	if err := db.Write(ctx, func(tx port.Tx) error {
		for i := range 65 {
			gk := "grp-" + string(rune('a'+i/26)) + string(rune('a'+i%26))
			if _, err := tx.UpsertGroup(gk, 100, 60, 100); err != nil {
				return err
			}
			if err := tx.MarkGroupSent(gk, 100); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("setup 65 groups: %v", err)
	}

	seen := map[string]bool{}
	var afterDue int64
	var afterKey string
	for {
		var page []notify.GroupRecord
		if err := db.Read(ctx, func(tx port.Tx) error {
			var err error
			page, err = tx.ListDueRepeats(200, afterDue, afterKey, 50)
			return err
		}); err != nil {
			t.Fatalf("ListDueRepeats: %v", err)
		}
		for _, g := range page {
			if seen[g.GroupKey] {
				t.Fatalf("duplicate group %q across cursor pages", g.GroupKey)
			}
			seen[g.GroupKey] = true
		}
		if len(page) < 50 {
			break
		}
		last := page[len(page)-1]
		afterDue = last.LastSentAt + last.RepeatAfterAt
		afterKey = last.GroupKey
	}
	if len(seen) != 65 {
		t.Fatalf("cursor pagination saw %d groups, want 65", len(seen))
	}

	if err := db.Write(ctx, func(tx port.Tx) error {
		return tx.UpdateGroupRepeatInterval("grp-aa", 0, 200)
	}); err != nil {
		t.Fatalf("UpdateGroupRepeatInterval: %v", err)
	}
	if err := db.Read(ctx, func(tx port.Tx) error {
		page, err := tx.ListDueRepeats(200, 0, "", 100)
		if err != nil {
			return err
		}
		if len(page) != 64 {
			t.Fatalf("after setting grp-aa interval=0, due count = %d, want 64", len(page))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
