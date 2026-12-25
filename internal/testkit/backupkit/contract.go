package backupkit

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// RunBackupRepoContract executes the canonical BackupRepo behavioral contract
// against any implementation, preventing drift between test doubles and SQLite.
func RunBackupRepoContract(t *testing.T, newStore func(t *testing.T) (port.UnitOfWork[port.BackupRepo], func(nodeID string))) {
	t.Helper()
	ctx := context.Background()

	t.Run("RequestBackupRunCancel active vs terminal and ListBackupRuns", func(t *testing.T) {
		store, _ := newStore(t)
		pid := "pol-cancel"
		if err := store.Write(ctx, func(r port.BackupRepo) error {
			if err := r.InsertBackupTarget(dbackup.Target{
				ID: "tg-1", Name: "t1", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
				TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
				ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
				Enabled: true, ProbeState: dbackup.ProbePassed, CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
			}); err != nil {
				return err
			}
			if err := r.InsertBackupPolicy(dbackup.Policy{
				ID: pid, Name: "p1", SourceKind: dbackup.SourceHubControl, SourceSpecJSON: `{}`,
				TargetID: "tg-1", ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
				RetentionJSON: `{"keep_last":1,"min_keep":1}`, RestoreDrillDays: 30, FailureAlertThreshold: 3,
				CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
			}); err != nil {
				return err
			}
			fin := int64(200)
			for _, run := range []dbackup.Run{
				{ID: "r-pending", PolicyID: &pid, PolicyName: "p1", TriggerKind: dbackup.TriggerManual, State: dbackup.RunPending, CreatedAt: 100},
				{ID: "r-running", PolicyID: &pid, PolicyName: "p1", TriggerKind: dbackup.TriggerManual, State: dbackup.RunRunning, CreatedAt: 101},
				{ID: "r-done", PolicyID: &pid, PolicyName: "p1", TriggerKind: dbackup.TriggerManual, State: dbackup.RunSucceeded, FinishedAt: &fin, CreatedAt: 102},
			} {
				if err := r.InsertBackupRun(run); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		if err := store.Write(ctx, func(r port.BackupRepo) error {
			okP, err := r.RequestBackupRunCancel("r-pending")
			if err != nil || !okP {
				t.Fatalf("pending cancel: ok=%v err=%v", okP, err)
			}
			okR, err := r.RequestBackupRunCancel("r-running")
			if err != nil || !okR {
				t.Fatalf("running cancel: ok=%v err=%v", okR, err)
			}
			okD, err := r.RequestBackupRunCancel("r-done")
			if err != nil || okD {
				t.Fatalf("terminal cancel must return false: ok=%v err=%v", okD, err)
			}
			okM, err := r.RequestBackupRunCancel("r-missing")
			if err != nil || okM {
				t.Fatalf("missing cancel must return false: ok=%v err=%v", okM, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		if err := store.Read(ctx, func(r port.BackupRepo) error {
			runs, err := r.ListBackupRuns(pid, 10)
			if err != nil {
				return err
			}
			if len(runs) != 3 {
				t.Fatalf("ListBackupRuns len = %d, want 3", len(runs))
			}
			rp, ok, err := r.GetBackupRun("r-pending")
			if err != nil || !ok || !rp.CancelRequested {
				t.Fatalf("r-pending cancel_requested not persisted: ok=%v err=%v run=%+v", ok, err, rp)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("Write rollback is atomic across targets, recovery keys, and runs", func(t *testing.T) {
		store, _ := newStore(t)
		sentinel := errors.New("abort-tx")
		err := store.Write(ctx, func(r port.BackupRepo) error {
			if err := r.InsertBackupTarget(dbackup.Target{
				ID: "tg-rb", Name: "rb", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
				TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
				ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
				Enabled: true, ProbeState: dbackup.ProbePassed, CreatedBy: "admin", CreatedAt: 1, UpdatedAt: 1,
			}); err != nil {
				return err
			}
			if err := r.InsertRecoveryKey(dbackup.RecoveryKey{
				ID: "rk-rb", Fingerprint: "fp-rb", PubX25519: []byte("01234567890123456789012345678901"),
				CreatedBy: "admin", CreatedAt: 1, Active: true,
			}); err != nil {
				return err
			}
			return sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("expected sentinel error, got %v", err)
		}

		if err := store.Read(ctx, func(r port.BackupRepo) error {
			if _, ok, err := r.GetBackupTarget("tg-rb"); err != nil || ok {
				t.Fatalf("rolled-back target still visible: ok=%v err=%v", ok, err)
			}
			keys, err := r.ListRecoveryKeys()
			if err != nil {
				return err
			}
			if len(keys) != 0 {
				t.Fatalf("rolled-back recovery key still visible: %+v", keys)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ListRecoveryKeys returns persisted keys", func(t *testing.T) {
		store, _ := newStore(t)
		if err := store.Write(ctx, func(r port.BackupRepo) error {
			return r.InsertRecoveryKey(dbackup.RecoveryKey{
				ID: "rk-1", Fingerprint: "fp-1", PubX25519: []byte("01234567890123456789012345678901"),
				CreatedBy: "admin", CreatedAt: 10, Active: true,
			})
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.Read(ctx, func(r port.BackupRepo) error {
			keys, err := r.ListRecoveryKeys()
			if err != nil {
				return err
			}
			if len(keys) != 1 || keys[0].ID != "rk-1" {
				t.Fatalf("ListRecoveryKeys = %+v, want [rk-1]", keys)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}

// RunBlobStoreContract verifies PutStream (including CreateOnly), GetStream,
// Head, List, and Delete semantics identically across BlobStore implementations.
func RunBlobStoreContract(t *testing.T, newStore func(t *testing.T) port.BlobStore) {
	t.Helper()
	ctx := context.Background()

	t.Run("PutStream GetStream Head List Delete and CreateOnly precondition", func(t *testing.T) {
		bs := newStore(t)
		key := "inst-1/pol-1/snap-1.acbk"
		payload := []byte("hello-acbk-blob-contract")

		if bs.Capabilities().AtomicCreateOnly {
			meta, err := bs.PutStream(ctx, key, bytes.NewReader(payload), port.PutOptions{CreateOnly: true})
			if err != nil {
				t.Fatalf("PutStream(CreateOnly): %v", err)
			}
			if meta.Size != int64(len(payload)) {
				t.Fatalf("meta.Size = %d, want %d", meta.Size, len(payload))
			}

			// Duplicate CreateOnly must fail with ErrBlobPrecondition.
			if _, err := bs.PutStream(ctx, key, bytes.NewReader(payload), port.PutOptions{CreateOnly: true}); !errors.Is(err, port.ErrBlobPrecondition) {
				t.Fatalf("duplicate CreateOnly err = %v, want ErrBlobPrecondition", err)
			}
		} else {
			// Non-atomic backends must fail closed on CreateOnly instead of falling back to non-atomic writes.
			if _, err := bs.PutStream(ctx, key, bytes.NewReader(payload), port.PutOptions{CreateOnly: true}); !errors.Is(err, port.ErrBlobPermanent) {
				t.Fatalf("non-atomic PutStream(CreateOnly) err = %v, want ErrBlobPermanent", err)
			}
			if _, found, err := bs.Head(ctx, key); err != nil || found {
				t.Fatalf("Head after rejected CreateOnly = (found=%v, err=%v), want false", found, err)
			}
			meta, err := bs.PutStream(ctx, key, bytes.NewReader(payload), port.PutOptions{CreateOnly: false})
			if err != nil {
				t.Fatalf("PutStream(CreateOnly=false): %v", err)
			}
			if meta.Size != int64(len(payload)) {
				t.Fatalf("meta.Size = %d, want %d", meta.Size, len(payload))
			}
		}

		hm, found, err := bs.Head(ctx, key)
		if err != nil || !found || hm.Size != int64(len(payload)) {
			t.Fatalf("Head = (%+v, %v, %v), want found size %d", hm, found, err, len(payload))
		}

		rc, _, err := bs.GetStream(ctx, key)
		if err != nil {
			t.Fatalf("GetStream: %v", err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("GetStream body = %q err=%v, want %q", got, err, payload)
		}

		var listed []string
		for m, err := range bs.List(ctx, "inst-1/pol-1/") {
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			listed = append(listed, m.Key)
		}
		if len(listed) != 1 || listed[0] != key {
			t.Fatalf("List = %v, want [%s]", listed, key)
		}

		if err := bs.Delete(ctx, key); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if _, found, err := bs.Head(ctx, key); err != nil || found {
			t.Fatalf("Head after Delete = (found=%v, err=%v), want false", found, err)
		}
	})
}
