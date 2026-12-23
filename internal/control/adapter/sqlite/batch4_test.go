package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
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
		due, err := tx.ListDueRepeats(399, 10)
		if err != nil {
			return err
		}
		if len(due) != 0 {
			t.Fatalf("expected 0 due repeats at t=399, got %d", len(due))
		}
		due, err = tx.ListDueRepeats(400, 10)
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
		due, err := tx.ListDueRepeats(9999, 10)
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
