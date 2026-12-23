package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func TestBackupTransitionStateGuards(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	db, err := Open(filepath.Join(dir, "ctl.db"), "mk-1")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	var tgID, polID, run1ID, run2ID, snapID string
	tgID, polID, run1ID, run2ID, snapID = "tg-1", "pol-1", "run-1", "run-2", "snap-1"
	now := int64(1766700000)

	if err := db.Write(ctx, func(r port.Tx) error {
		if err := r.InsertBackupTarget(dbackup.Target{
			ID: tgID, Name: "t1", Kind: dbackup.TargetS3,
			ConfigJSON:   `{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"b","prefix":"p","addressing":"path"}`,
			SecretSealed: []byte("sealed"), TransferMode: dbackup.TransferDirect, NetworkScope: dbackup.NetworkPublic,
			ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
			Enabled: true, ProbeState: dbackup.ProbeUnprobed, CreatedBy: "admin", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		if err := r.InsertBackupPolicy(dbackup.Policy{
			ID: polID, Name: "p1", SourceKind: dbackup.SourceHubControl, TargetID: tgID,
			ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
			RetentionJSON: `{"keep_last":1,"min_keep":1}`, FailureAlertThreshold: 1,
			Enabled: true, CreatedBy: "admin", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		if err := r.InsertBackupRun(dbackup.Run{
			ID: run1ID, PolicyID: &polID, PolicyName: "p1", TriggerKind: dbackup.TriggerManual,
			State: dbackup.RunRunning, LeaseToken: "tok-1", StartedAt: &now, CreatedAt: now,
		}); err != nil {
			return err
		}
		if err := r.InsertBackupRun(dbackup.Run{
			ID: run2ID, PolicyID: &polID, PolicyName: "p1", TriggerKind: dbackup.TriggerManual,
			State: dbackup.RunRunning, LeaseToken: "tok-2", StartedAt: &now, CreatedAt: now,
		}); err != nil {
			return err
		}
		return r.InsertBackupSnapshot(dbackup.Snapshot{
			ID: snapID, PolicyID: polID, TargetID: tgID, RunID: run1ID,
			ObjectKey: "k.acbk", ManifestKey: "k.manifest.json",
			ManifestSHA256: "m1", PrevManifestSHA256: "genesis",
			CiphertextSHA256: "c1", CiphertextBytes: 128,
			EnvelopeKind: dbackup.EnvelopeRecoveryX25519, RecoveryKeyFP: func() *string { s := "fp-1"; return &s }(),
			VerifyState: dbackup.VerifyUnverified, CreatedAt: now,
		})
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// 1. Cancel wins -> subsequent Succeed with SAME lease_token MUST NOT overwrite terminal cancelled state.
	fin := now + 10
	if err := db.Write(ctx, func(r port.Tx) error {
		ok, err := r.TransitionBackupRun(run1ID, "tok-1", dbackup.EventCancel, port.RunPatch{
			FinishedAt: &fin, ErrorCode: "cancelled", ErrorDetail: "token=super-secret-token\nline2",
		})
		if err != nil || !ok {
			t.Fatalf("EventCancel = (%v, %v), want (true, nil)", ok, err)
		}
		ok2, err := r.TransitionBackupRun(run1ID, "tok-1", dbackup.EventSucceed, port.RunPatch{
			FinishedAt: &fin, BytesWritten: 999,
		})
		if err != nil {
			t.Fatalf("EventSucceed err: %v", err)
		}
		if ok2 {
			t.Fatal("EventSucceed after EventCancel must return updated=false")
		}
		return nil
	}); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	var got1 dbackup.Run
	_ = db.Read(ctx, func(r port.Tx) error {
		got1, _, _ = r.GetBackupRun(run1ID)
		return nil
	})
	if got1.State != dbackup.RunCancelled {
		t.Fatalf("run1.State = %s, want cancelled", got1.State)
	}
	if strings.Contains(got1.ErrorDetail, "super-secret-token") || strings.Contains(got1.ErrorDetail, "\n") {
		t.Fatalf("run1.ErrorDetail was not redacted: %q", got1.ErrorDetail)
	}

	// 2. Succeed wins -> subsequent Cancel with SAME lease_token MUST NOT overwrite terminal succeeded state.
	if err := db.Write(ctx, func(r port.Tx) error {
		ok, err := r.TransitionBackupRun(run2ID, "tok-2", dbackup.EventSucceed, port.RunPatch{
			FinishedAt: &fin, BytesWritten: 42,
		})
		if err != nil || !ok {
			t.Fatalf("EventSucceed = (%v, %v), want (true, nil)", ok, err)
		}
		ok2, err := r.TransitionBackupRun(run2ID, "tok-2", dbackup.EventCancel, port.RunPatch{
			FinishedAt: &fin, ErrorCode: "cancelled",
		})
		if err != nil || ok2 {
			t.Fatalf("EventCancel after EventSucceed = (%v, %v), want (false, nil)", ok2, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("write 2: %v", err)
	}

	// 3. Snapshot verify_state predecessor guard: unverified -> verified_restore MUST be rejected.
	if err := db.Write(ctx, func(r port.Tx) error {
		if ok, err := r.TransitionBackupSnapshotVerify(snapID, dbackup.VerifyRestore, now+1); err != nil || ok {
			t.Fatalf("unverified -> verified_restore = (%v, %v), want (false, nil)", ok, err)
		}
		if ok, err := r.TransitionBackupSnapshotVerify(snapID, dbackup.VerifyFailed, now+2); err != nil || !ok {
			t.Fatalf("unverified -> verify_failed = (%v, %v), want (true, nil)", ok, err)
		}
		if ok, err := r.TransitionBackupSnapshotVerify(snapID, dbackup.VerifyRestore, now+3); err != nil || ok {
			t.Fatalf("verify_failed -> verified_restore = (%v, %v), want (false, nil)", ok, err)
		}
		if ok, err := r.TransitionBackupSnapshotVerify(snapID, dbackup.VerifyIntegrity, now+4); err != nil || !ok {
			t.Fatalf("verify_failed -> verified_integrity = (%v, %v), want (true, nil)", ok, err)
		}
		if ok, err := r.TransitionBackupSnapshotVerify(snapID, dbackup.VerifyRestore, now+5); err != nil || !ok {
			t.Fatalf("verified_integrity -> verified_restore = (%v, %v), want (true, nil)", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("write 3: %v", err)
	}
}
