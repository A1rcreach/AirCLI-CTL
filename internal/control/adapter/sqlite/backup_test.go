package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func TestSQLiteBackupFastRestartRecoveryAndPolicyChainHeadReset(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	db, err := Open(filepath.Join(dir, "ctl.db"), "mk-1")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var pid = "pol-1"
	if err := db.Write(ctx, func(tx port.Tx) error {
		if err := tx.InsertBackupTarget(dbackup.Target{
			ID: "tg-1", Name: "t1", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
			TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
			ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
			Enabled: true, ProbeState: dbackup.ProbePassed, CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
		}); err != nil {
			return err
		}
		if err := tx.InsertBackupTarget(dbackup.Target{
			ID: "tg-2", Name: "t2", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp2"}`,
			TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
			ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
			Enabled: true, ProbeState: dbackup.ProbePassed, CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
		}); err != nil {
			return err
		}
		if err := tx.InsertBackupPolicy(dbackup.Policy{
			ID: pid, Name: "p1", SourceKind: dbackup.SourceHubControl, SourceSpecJSON: `{}`,
			TargetID: "tg-1", ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
			RetentionJSON: `{"keep_last":1,"min_keep":1}`, RestoreDrillDays: 30, FailureAlertThreshold: 3,
			ChainHeadSHA256: strings.Repeat("a", 64), CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
		}); err != nil {
			return err
		}
		if err := tx.InsertBackupRun(dbackup.Run{
			ID: "run-1", PolicyID: &pid, PolicyName: "p1", TriggerKind: dbackup.TriggerManual,
			State: dbackup.RunRunning, LeaseToken: "tok-1", CreatedAt: 100,
		}); err != nil {
			return err
		}
		_, err := tx.AcquireBackupLease(dbackup.Lease{
			PolicyID: pid, RunID: "run-1", LeaseToken: "tok-1", LeasedUntil: 999999,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// RecoverAllInflightBackupRuns must reap even future leases.
	if err := db.Write(ctx, func(tx port.Tx) error {
		reaped, err := tx.RecoverAllInflightBackupRuns(110)
		if err != nil {
			return err
		}
		if len(reaped) != 1 || reaped[0].State != dbackup.RunInterrupted {
			t.Fatalf("expected 1 interrupted run, got %+v", reaped)
		}
		// Acquiring a new lease immediately must succeed (no deadlock).
		if err := tx.InsertBackupRun(dbackup.Run{ID: "run-2", PolicyID: &pid, PolicyName: "p1", TriggerKind: dbackup.TriggerManual, State: dbackup.RunRunning, LeaseToken: "tok-2", CreatedAt: 110}); err != nil {
			return err
		}
		ok, err := tx.AcquireBackupLease(dbackup.Lease{
			PolicyID: pid, RunID: "run-2", LeaseToken: "tok-2", LeasedUntil: 200,
		})
		if err != nil || !ok {
			t.Fatalf("expected lease acquisition after fast restart recovery: ok=%v err=%v", ok, err)
		}
		// Expired lease cleanup via RecoverOrphanBackupRuns.
		if _, err := tx.RecoverOrphanBackupRuns(201); err != nil {
			return err
		}
		if err := tx.InsertBackupRun(dbackup.Run{ID: "run-3", PolicyID: &pid, PolicyName: "p1", TriggerKind: dbackup.TriggerManual, State: dbackup.RunRunning, LeaseToken: "tok-3", CreatedAt: 201}); err != nil {
			return err
		}
		ok2, err := tx.AcquireBackupLease(dbackup.Lease{
			PolicyID: pid, RunID: "run-3", LeaseToken: "tok-3", LeasedUntil: 300,
		})
		if err != nil || !ok2 {
			t.Fatalf("expected lease acquisition after expired lease reap: ok=%v err=%v", ok2, err)
		}

		// P2 #12: UpdateBackupPolicy persists cleared chain_head_sha256.
		pol, _, err := tx.GetBackupPolicy(pid)
		if err != nil {
			return err
		}
		pol.TargetID = "tg-2"
		pol.ChainHeadSHA256 = ""
		return tx.UpdateBackupPolicy(pol)
	}); err != nil {
		t.Fatal(err)
	}

	if err := db.Read(ctx, func(tx port.Tx) error {
		pol, _, err := tx.GetBackupPolicy(pid)
		if err != nil {
			return err
		}
		if pol.TargetID != "tg-2" || pol.ChainHeadSHA256 != "" {
			t.Fatalf("expected chain_head_sha256 cleared in SQLite, got target=%s head=%q", pol.TargetID, pol.ChainHeadSHA256)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteBackupRecoveryHonorsCancelRequested(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	db, err := Open(filepath.Join(dir, "ctl.db"), "mk-1")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	p1, p2 := "pol-1", "pol-2"
	if err := db.Write(ctx, func(tx port.Tx) error {
		for _, tid := range []string{"tg-1", "tg-2"} {
			if err := tx.InsertBackupTarget(dbackup.Target{
				ID: tid, Name: tid, Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
				TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
				ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
				Enabled: true, ProbeState: dbackup.ProbePassed, CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
			}); err != nil {
				return err
			}
		}
		nodeID := "node-1"
		if err := tx.NodePut(dn.Node{ID: nodeID, Name: nodeID, Status: dn.StatusOnline, CertFP: "fp-1", PublicKey: "pk-1"}); err != nil {
			return err
		}
		for i, pid := range []string{p1, p2} {
			tid := []string{"tg-1", "tg-2"}[i]
			pol := dbackup.Policy{
				ID: pid, Name: pid, SourceKind: dbackup.SourceHubControl, SourceSpecJSON: `{}`,
				TargetID: tid, ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
				RetentionJSON: `{"keep_last":1,"min_keep":1}`, RestoreDrillDays: 30, FailureAlertThreshold: 3,
				CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
			}
			if i == 1 {
				pol.SourceKind = dbackup.SourceHostPaths
				pol.NodeID = &nodeID
				pol.SourceSpecJSON = `{"paths":["/etc"]}`
			}
			if err := tx.InsertBackupPolicy(pol); err != nil {
				return err
			}
		}
		// Restart recovery: run-cancel has cancel_requested=1, run-normal has 0.
		for _, r := range []dbackup.Run{
			{ID: "run-cancel", PolicyID: &p1, PolicyName: p1, TriggerKind: dbackup.TriggerManual, State: dbackup.RunRunning, LeaseToken: "tok-c", CreatedAt: 100},
			{ID: "run-normal", PolicyID: &p2, PolicyName: p2, TriggerKind: dbackup.TriggerManual, State: dbackup.RunPending, LeaseToken: "tok-n", CreatedAt: 100},
		} {
			if err := tx.InsertBackupRun(r); err != nil {
				return err
			}
		}
		ok, err := tx.RequestBackupRunCancel("run-cancel")
		if err != nil || !ok {
			t.Fatalf("RequestBackupRunCancel(run-cancel): ok=%v err=%v", ok, err)
		}
		reaped, err := tx.RecoverAllInflightBackupRuns(150)
		if err != nil {
			return err
		}
		if len(reaped) != 2 {
			t.Fatalf("expected 2 reaped runs, got %d", len(reaped))
		}
		byID := map[string]dbackup.Run{}
		for _, r := range reaped {
			byID[r.ID] = r
		}
		if byID["run-cancel"].State != dbackup.RunCancelled || byID["run-cancel"].ErrorCode != "cancelled" {
			t.Fatalf("expected run-cancel -> cancelled, got %+v", byID["run-cancel"])
		}
		if byID["run-normal"].State != dbackup.RunInterrupted || byID["run-normal"].ErrorCode != "interrupted" {
			t.Fatalf("expected run-normal -> interrupted, got %+v", byID["run-normal"])
		}

		// Lease expiry recovery: orphan-cancel has cancel_requested=1, orphan-normal has 0.
		for _, r := range []dbackup.Run{
			{ID: "orphan-cancel", PolicyID: &p1, PolicyName: p1, TriggerKind: dbackup.TriggerManual, State: dbackup.RunRunning, LeaseToken: "tok-oc", CreatedAt: 200},
			{ID: "orphan-normal", PolicyID: &p2, PolicyName: p2, TriggerKind: dbackup.TriggerManual, State: dbackup.RunRunning, LeaseToken: "tok-on", CreatedAt: 200},
		} {
			if err := tx.InsertBackupRun(r); err != nil {
				return err
			}
			if _, err := tx.AcquireBackupLease(dbackup.Lease{
				PolicyID: *r.PolicyID, RunID: r.ID, LeaseToken: r.LeaseToken, LeasedUntil: 250,
			}); err != nil {
				return err
			}
		}
		ok, err = tx.RequestBackupRunCancel("orphan-cancel")
		if err != nil || !ok {
			t.Fatalf("RequestBackupRunCancel(orphan-cancel): ok=%v err=%v", ok, err)
		}
		orphans, err := tx.RecoverOrphanBackupRuns(251)
		if err != nil {
			return err
		}
		if len(orphans) != 2 {
			t.Fatalf("expected 2 reaped orphans, got %d", len(orphans))
		}
		oByID := map[string]dbackup.Run{}
		for _, r := range orphans {
			oByID[r.ID] = r
		}
		if oByID["orphan-cancel"].State != dbackup.RunCancelled || oByID["orphan-cancel"].ErrorCode != "cancelled" {
			t.Fatalf("expected orphan-cancel -> cancelled, got %+v", oByID["orphan-cancel"])
		}
		if oByID["orphan-normal"].State != dbackup.RunInterrupted || oByID["orphan-normal"].ErrorCode != "interrupted" {
			t.Fatalf("expected orphan-normal -> interrupted, got %+v", oByID["orphan-normal"])
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
