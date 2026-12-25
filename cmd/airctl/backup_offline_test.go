package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/backupfmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/masterkey"
	ctlsqlite "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	ctlwiring "github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

func callBackupOp(t *testing.T, m *backup.Module, op api.Op, params any) any {
	t.Helper()
	for _, d := range m.Ops() {
		if d.Op == op {
			res, err := d.Handler(&module.Call{
				Ctx:    context.Background(),
				Caller: module.Caller{User: "admin"},
				Params: params,
			})
			if err != nil {
				t.Fatalf("%s failed: %v", op, err)
			}
			return res
		}
	}
	t.Fatalf("op %s not registered", op)
	return nil
}

func TestEndToEndHubSelfBackupVerifyAndOfflineRestore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	_ = os.Chmod(root, 0o700)
	dbDir := filepath.Join(root, "db")
	_ = os.MkdirAll(dbDir, 0o700)
	dbPath := filepath.Join(dbDir, "ctl.db")
	credDir := filepath.Join(root, "creds")
	_ = os.MkdirAll(credDir, 0o700)
	tmpDir := filepath.Join(root, "tmp")
	_ = os.MkdirAll(tmpDir, 0o700)
	targetDir := filepath.Join(root, "backups")
	_ = os.MkdirAll(targetDir, 0o700)

	idGen := ids.Random{Clock: clock.System{}}
	oldMasterRaw := idGen.Secret(masterkey.Size)
	if err := os.WriteFile(filepath.Join(credDir, api.CTLMasterKey), oldMasterRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	oldMaster, err := masterkey.New(oldMasterRaw, idGen)
	if err != nil {
		t.Fatal(err)
	}
	db, err := ctlsqlite.Open(dbPath, oldMaster.ID())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var origInstallID string
	_ = db.Read(ctx, func(tx port.Tx) error {
		origInstallID, _ = tx.InstallationID()
		return nil
	})
	if origInstallID == "" {
		t.Fatal("expected non-empty meta.installation_id")
	}

	// Verify credDirMasterKeyReader refuses unpromoted rotation window.
	nextMasterRaw := idGen.Secret(masterkey.Size)
	nextCredPath := filepath.Join(credDir, api.CTLMasterKeyNext)
	if err := os.WriteFile(nextCredPath, nextMasterRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	mkReader := credDirMasterKeyReader{dir: credDir, ids: idGen}
	if _, err := mkReader.ReadForBackup(oldMaster.ID()); err == nil || !strings.Contains(err.Error(), "rotation") {
		t.Fatalf("expected rotation refusal, got %v", err)
	}
	_ = os.Remove(nextCredPath)

	mod := &backup.Module{
		Store:      ctlwiring.View(db, func(tx port.Tx) port.BackupRepo { return tx }),
		Sealer:     oldMaster,
		Clock:      clock.System{},
		IDs:        idGen,
		Blobs:      newBackupBlobStoreFactory(clock.System{}, idGen),
		Codec:      &backupfmt.Codec{IDs: idGen},
		RecCodec:   &backupfmt.RecoveryCodec{IDs: idGen},
		Hub:        ctlHubSnapshotter{db: db, dbPath: dbPath, tmpDir: tmpDir},
		MasterKeys: mkReader,
	}

	// Insert an orphan run to verify crash recovery in Dormant mode.
	_ = db.Write(ctx, func(tx port.Tx) error {
		return tx.InsertBackupRun(dbackup.Run{
			ID: "orphan-1", PolicyName: "hub", TriggerKind: dbackup.TriggerManual, State: dbackup.RunRunning, CreatedAt: 100,
		})
	})
	if err := mod.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer mod.Stop()
	if mod.Activation() != dbackup.ActivationDormant || mod.GoroutineActive() {
		t.Fatal("expected Dormant & 0 goroutines after Start")
	}

	// 1. Recovery key ceremony (24-word mnemonic).
	initRes := callBackupOp(t, mod, api.OpBackupRecoveryKeyInit, &api.BackupRecoveryKeyInitParams{
		Format: "mnemonic",
	}).(api.BackupRecoveryKeyInitResult)
	callBackupOp(t, mod, api.OpBackupRecoveryKeyConfirm, &api.BackupRecoveryKeyConfirmParams{
		PendingID: initRes.PendingID,
		Code:      initRes.Fingerprint[len(initRes.Fingerprint)-8:],
	})

	// 2. Create an enabled filesystem target + also create a sealed S3 target (to test ResealAll on backup_targets.secret_sealed!).
	fsTg := callBackupOp(t, mod, api.OpBackupTargetCreate, &api.BackupTargetCreateParams{
		Name:              "local-fs",
		Kind:              "filesystem",
		Config:            json.RawMessage(`{"path":"` + targetDir + `","prefix":"hub"}`),
		TransferMode:      "hub_relay",
		NetworkScope:      "public",
		ConditionalCreate: "required",
		RetentionLock:     json.RawMessage(`{"mode":"none"}`),
		Enabled:           ptrOf(true),
	}).(api.BackupTargetInfo)

	s3Tg := callBackupOp(t, mod, api.OpBackupTargetCreate, &api.BackupTargetCreateParams{
		Name:              "sealed-s3",
		Kind:              "s3",
		Config:            json.RawMessage(`{"endpoint":"https://s3.example.com","bucket":"b","region":"us-east-1","prefix":"","addressing":"path"}`),
		Secret:            json.RawMessage(`{"access_key_id":"AKIA1","secret_access_key":"SUPERSECRET"}`),
		GenerateTargetKey: true,
		TransferMode:      "hub_relay",
		NetworkScope:      "public",
		ConditionalCreate: "required",
		RetentionLock:     json.RawMessage(`{"mode":"none"}`),
		Enabled:           ptrOf(false),
	}).(api.BackupTargetInfo)

	// Target probe does not wake scheduler when no policy enabled.
	probe := callBackupOp(t, mod, api.OpBackupTargetProbe, &api.BackupIDParams{ID: fsTg.ID}).(api.BackupTargetProbeResult)
	if !probe.Reachable || !probe.ConditionalCreateSupported {
		t.Fatalf("probe failed: %+v", probe)
	}
	if mod.GoroutineActive() {
		t.Fatal("probe must not wake scheduler")
	}

	// 3. Create and enable Hub self-backup policy.
	enTrue := true
	drill := 30
	thresh := 3
	pol := callBackupOp(t, mod, api.OpBackupPolicyCreate, &api.BackupPolicyCreateParams{
		Name:                  "hub-self",
		SourceKind:            "hub_control",
		SourceSpec:            json.RawMessage(`{}`),
		TargetID:              fsTg.ID,
		ScheduleExpr:          "@daily",
		Timezone:              "UTC",
		MisfirePolicy:         "skip",
		Retention:             json.RawMessage(`{"keep_last":5,"hourly":0,"daily":7,"weekly":0,"monthly":0,"yearly":0,"max_age_days":0,"min_keep":1}`),
		RestoreDrillDays:      &drill,
		FailureAlertThreshold: &thresh,
		Enabled:               &enTrue,
	}).(api.BackupPolicyInfo)

	if !mod.GoroutineActive() {
		t.Fatal("expected Active scheduler after enabling policy")
	}

	// 4. Execute Hub self-backup and verify ciphertext integrity.
	run := callBackupOp(t, mod, api.OpBackupRunStart, &api.BackupRunStartParams{PolicyID: pol.ID}).(api.BackupRunInfo)
	deadline := time.Now().Add(10 * time.Second)
	var finalRun api.BackupRunInfo
	for time.Now().Before(deadline) {
		finalRun = callBackupOp(t, mod, api.OpBackupRunShow, &api.BackupIDParams{ID: run.ID}).(api.BackupRunInfo)
		if finalRun.State != "pending" && finalRun.State != "running" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if finalRun.State != "succeeded" {
		t.Fatalf("hub backup failed: state=%s code=%s detail=%s", finalRun.State, finalRun.ErrorCode, finalRun.ErrorDetail)
	}

	snaps := callBackupOp(t, mod, api.OpBackupSnapshotList, &api.BackupSnapshotListParams{PolicyID: pol.ID}).(api.BackupSnapshotListResult)
	if len(snaps.Snapshots) != 1 {
		t.Fatalf("expected 1 snapshot, got %d", len(snaps.Snapshots))
	}
	snapID := snaps.Snapshots[0].ID
	ver := callBackupOp(t, mod, api.OpBackupSnapshotVerify, &api.BackupIDParams{ID: snapID}).(api.BackupSnapshotInfo)
	if ver.VerifyState != "verified_integrity" {
		t.Fatalf("verify_state=%s want verified_integrity", ver.VerifyState)
	}

	// 5. Offline drill (--drill-only) using the 24-word mnemonic via stdin.
	drillRep, err := runRestoreHub(ctx, restoreHubOptions{
		FromDir:       "file://" + targetDir,
		SnapshotID:    snapID,
		MnemonicStdin: true,
		DrillOnly:     true,
		Stdin:         bytes.NewBufferString(initRes.Carrier),
	})
	if err != nil || drillRep.InstallationID != origInstallID {
		t.Fatalf("drill failed: rep=%+v err=%v", drillRep, err)
	}

	// 6. Fail-closed refusal on non-empty target DB without --replace-existing + confirm phrase.
	restoredDir := filepath.Join(root, "restored")
	_ = os.MkdirAll(restoredDir, 0o700)
	restoredDBPath := filepath.Join(restoredDir, "ctl.db")
	_ = os.WriteFile(restoredDBPath, []byte("existing-data"), 0o600)
	if _, err := runRestoreHub(ctx, restoreHubOptions{
		FromDir:       targetDir,
		SnapshotID:    snapID,
		MnemonicStdin: true,
		TargetDB:      restoredDBPath,
		Stdin:         bytes.NewBufferString(initRes.Carrier),
	}); err == nil {
		t.Fatal("expected fail-closed refusal on non-empty target DB")
	}

	// 7. Full offline restore with --replace-existing + confirm phrase -> regenerates ctl-master and reseals all sealed columns!
	newMasterPath := filepath.Join(restoredDir, "ctl-master.new")
	rep, err := runRestoreHub(ctx, restoreHubOptions{
		FromDir:         targetDir,
		SnapshotID:      snapID,
		MnemonicStdin:   true,
		TargetDB:        restoredDBPath,
		ReplaceExisting: true,
		ConfirmReplace:  replaceConfirmPhrase,
		NewMasterKeyOut: newMasterPath,
		Stdin:           bytes.NewBufferString(initRes.Carrier),
	})
	if err != nil {
		t.Fatalf("restore-hub failed: %v", err)
	}
	if rep.InstallationID != origInstallID {
		t.Fatalf("installation_id changed: got %s want %s", rep.InstallationID, origInstallID)
	}
	if rep.NewMasterKeyID == "" || rep.NewMasterKeyID == oldMaster.ID() {
		t.Fatalf("expected regenerated new master key ID, got %s", rep.NewMasterKeyID)
	}

	// 8. Verify restored DB: new ctl-master opens s3Tg secret_sealed & target_key_sealed, old ctl-master CANNOT!
	newRaw, err := os.ReadFile(newMasterPath)
	if err != nil {
		t.Fatal(err)
	}
	newMaster, err := masterkey.New(newRaw, idGen)
	if err != nil {
		t.Fatal(err)
	}
	restoredDB, err := ctlsqlite.Open(restoredDBPath, newMaster.ID())
	if err != nil {
		t.Fatal(err)
	}
	defer restoredDB.Close()

	var tgAfter dbackup.Target
	var instAfter, mkAfter string
	if err := restoredDB.Read(ctx, func(tx port.Tx) error {
		instAfter, _ = tx.InstallationID()
		mkAfter, _ = tx.MasterKeyID()
		tgAfter, _, _ = tx.GetBackupTarget(s3Tg.ID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if instAfter != origInstallID || mkAfter != newMaster.ID() {
		t.Fatalf("meta mismatch: inst=%s mk=%s", instAfter, mkAfter)
	}
	bind := port.Binding{Table: "backup_targets", Row: s3Tg.ID, Purpose: "backup-target-secret"}
	plain, err := newMaster.Open(bind, tgAfter.SecretSealed)
	if err != nil || !strings.Contains(string(plain), "SUPERSECRET") {
		t.Fatalf("new master failed to open resealed secret: err=%v", err)
	}
	if _, err := oldMaster.Open(bind, tgAfter.SecretSealed); err == nil {
		t.Fatal("old master must NOT open resealed secret")
	}

	// Verify audit chain of restored DB is intact and contains backup.restore_hub.
	if _, err := verifyHubSQLiteFile(ctx, restoredDBPath); err != nil {
		t.Fatalf("restored DB audit chain verification failed: %v", err)
	}

	// Disable policy -> Draining -> Dormant with 0 goroutines.
	callBackupOp(t, mod, api.OpBackupPolicyDisable, &api.BackupIDParams{ID: pol.ID})
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && mod.GoroutineActive() {
		time.Sleep(20 * time.Millisecond)
	}
	if mod.GoroutineActive() || mod.Activation() != dbackup.ActivationDormant {
		t.Fatal("expected Dormant & 0 goroutines after disable")
	}
}

func TestRestoreHubRequiresNewMasterKeyOutCleansWALSHMAndVerifiesManifest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	_ = os.Chmod(root, 0o700)
	dbDir := filepath.Join(root, "db")
	_ = os.MkdirAll(dbDir, 0o700)
	dbPath := filepath.Join(dbDir, "ctl.db")
	credDir := filepath.Join(root, "creds")
	_ = os.MkdirAll(credDir, 0o700)
	tmpDir := filepath.Join(root, "tmp")
	_ = os.MkdirAll(tmpDir, 0o700)
	targetDir := filepath.Join(root, "backups")
	_ = os.MkdirAll(targetDir, 0o700)

	idGen := ids.Random{Clock: clock.System{}}
	oldMasterRaw := idGen.Secret(masterkey.Size)
	_ = os.WriteFile(filepath.Join(credDir, api.CTLMasterKey), oldMasterRaw, 0o600)
	oldMaster, err := masterkey.New(oldMasterRaw, idGen)
	if err != nil {
		t.Fatal(err)
	}
	db, err := ctlsqlite.Open(dbPath, oldMaster.ID())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	mod := &backup.Module{
		Store:      ctlwiring.View(db, func(tx port.Tx) port.BackupRepo { return tx }),
		Sealer:     oldMaster,
		Clock:      clock.System{},
		IDs:        idGen,
		Blobs:      newBackupBlobStoreFactory(clock.System{}, idGen),
		Codec:      &backupfmt.Codec{IDs: idGen},
		RecCodec:   &backupfmt.RecoveryCodec{IDs: idGen},
		Hub:        ctlHubSnapshotter{db: db, dbPath: dbPath, tmpDir: tmpDir},
		MasterKeys: credDirMasterKeyReader{dir: credDir, ids: idGen},
	}
	if err := mod.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer mod.Stop()

	initRes := callBackupOp(t, mod, api.OpBackupRecoveryKeyInit, &api.BackupRecoveryKeyInitParams{Format: "bech32"}).(api.BackupRecoveryKeyInitResult)
	callBackupOp(t, mod, api.OpBackupRecoveryKeyConfirm, &api.BackupRecoveryKeyConfirmParams{
		PendingID: initRes.PendingID,
		Code:      initRes.Fingerprint[len(initRes.Fingerprint)-8:],
	})
	fsTg := callBackupOp(t, mod, api.OpBackupTargetCreate, &api.BackupTargetCreateParams{
		Name: "fs", Kind: "filesystem", Config: json.RawMessage(`{"path":"` + targetDir + `","prefix":"hub"}`),
		TransferMode: "hub_relay", NetworkScope: "public", ConditionalCreate: "required",
		RetentionLock: json.RawMessage(`{"mode":"none"}`), Enabled: ptrOf(true),
	}).(api.BackupTargetInfo)
	enTrue, drill, thresh := true, 30, 3
	pol := callBackupOp(t, mod, api.OpBackupPolicyCreate, &api.BackupPolicyCreateParams{
		Name: "hub-p", SourceKind: "hub_control", SourceSpec: json.RawMessage(`{}`), TargetID: fsTg.ID,
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: "skip",
		Retention:        json.RawMessage(`{"keep_last":5,"hourly":0,"daily":0,"weekly":0,"monthly":0,"yearly":0,"max_age_days":0,"min_keep":1}`),
		RestoreDrillDays: &drill, FailureAlertThreshold: &thresh, Enabled: &enTrue,
	}).(api.BackupPolicyInfo)
	run := callBackupOp(t, mod, api.OpBackupRunStart, &api.BackupRunStartParams{PolicyID: pol.ID}).(api.BackupRunInfo)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		r := callBackupOp(t, mod, api.OpBackupRunShow, &api.BackupIDParams{ID: run.ID}).(api.BackupRunInfo)
		if r.State != "pending" && r.State != "running" {
			if r.State != "succeeded" {
				t.Fatalf("backup failed: %+v", r)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	snaps := callBackupOp(t, mod, api.OpBackupSnapshotList, &api.BackupSnapshotListParams{PolicyID: pol.ID}).(api.BackupSnapshotListResult)
	snapID := snaps.Snapshots[0].ID

	// P0 #1: non-drill restore without --new-master-key-out must fail closed.
	dstDir := filepath.Join(root, "dst")
	_ = os.MkdirAll(dstDir, 0o700)
	dstDB := filepath.Join(dstDir, "ctl.db")
	if _, err := runRestoreHub(ctx, restoreHubOptions{
		FromDir:          targetDir,
		SnapshotID:       snapID,
		RecoveryKeyStdin: true,
		TargetDB:         dstDB,
		Stdin:            bytes.NewBufferString(initRes.Carrier),
	}); err == nil || !strings.Contains(err.Error(), "--new-master-key-out") {
		t.Fatalf("expected --new-master-key-out fail-closed error, got %v", err)
	}

	// P1 #6: MaxDecompressedBytes limit rejects oversized tar stream.
	if _, err := runRestoreHub(ctx, restoreHubOptions{
		FromDir:              targetDir,
		SnapshotID:           snapID,
		RecoveryKeyStdin:     true,
		DrillOnly:            true,
		MaxDecompressedBytes: 1024,
		Stdin:                bytes.NewBufferString(initRes.Carrier),
	}); err == nil || !strings.Contains(err.Error(), "maximum allowed size") {
		t.Fatalf("expected decompressed size limit error, got %v", err)
	}

	// P0 #1: stale -wal/-shm sidecars are removed when replacing existing DB.
	_ = os.WriteFile(dstDB, []byte("old-db"), 0o600)
	_ = os.WriteFile(dstDB+"-wal", []byte("stale-wal"), 0o600)
	_ = os.WriteFile(dstDB+"-shm", []byte("stale-shm"), 0o600)
	newKeyPath := filepath.Join(dstDir, "ctl-master.new")
	if _, err := runRestoreHub(ctx, restoreHubOptions{
		FromDir:          targetDir,
		SnapshotID:       snapID,
		RecoveryKeyStdin: true,
		TargetDB:         dstDB,
		ReplaceExisting:  true,
		ConfirmReplace:   replaceConfirmPhrase,
		NewMasterKeyOut:  newKeyPath,
		Stdin:            bytes.NewBufferString(initRes.Carrier),
	}); err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if _, err := os.Stat(dstDB + "-wal"); !os.IsNotExist(err) {
		t.Fatalf("expected stale -wal removed, err=%v", err)
	}
	if _, err := os.Stat(dstDB + "-shm"); !os.IsNotExist(err) {
		t.Fatalf("expected stale -shm removed, err=%v", err)
	}
	if info, err := os.Stat(newKeyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 new master key file, info=%v err=%v", info, err)
	}

	// P1 #6: tampered manifest ciphertext_sha256 must be rejected.
	var manPath string
	_ = filepath.WalkDir(targetDir, func(p string, d os.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(p, ".manifest.json") {
			manPath = p
		}
		return nil
	})
	rawMan, err := os.ReadFile(manPath)
	if err != nil {
		t.Fatal(err)
	}
	var m port.ACBKManifest
	_ = json.Unmarshal(rawMan, &m)
	m.CiphertextSHA256 = strings.Repeat("0", 64)
	tampered, _ := json.Marshal(m)
	_ = os.WriteFile(manPath, tampered, 0o600)
	if _, err := runRestoreHub(ctx, restoreHubOptions{
		FromDir:          targetDir,
		SnapshotID:       snapID,
		RecoveryKeyStdin: true,
		DrillOnly:        true,
		Stdin:            bytes.NewBufferString(initRes.Carrier),
	}); err == nil || !strings.Contains(err.Error(), "ciphertext sha256 mismatch") {
		t.Fatalf("expected ciphertext sha256 mismatch, got %v", err)
	}
}

func TestRestoreHubCommitFaultInjectionAndRealAEADVerify(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	_ = os.Chmod(root, 0o700)
	dbDir := filepath.Join(root, "db")
	_ = os.MkdirAll(dbDir, 0o700)
	dbPath := filepath.Join(dbDir, "ctl.db")
	credDir := filepath.Join(root, "creds")
	_ = os.MkdirAll(credDir, 0o700)
	tmpDir := filepath.Join(root, "tmp")
	_ = os.MkdirAll(tmpDir, 0o700)
	targetDir := filepath.Join(root, "backups")
	_ = os.MkdirAll(targetDir, 0o700)

	idGen := ids.Random{Clock: clock.System{}}
	oldRaw := idGen.Secret(masterkey.Size)
	if err := os.WriteFile(filepath.Join(credDir, api.CTLMasterKey), oldRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	oldMaster, err := masterkey.New(oldRaw, idGen)
	if err != nil {
		t.Fatal(err)
	}
	db, err := ctlsqlite.Open(dbPath, oldMaster.ID())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	mod := &backup.Module{
		Store:      ctlwiring.View(db, func(tx port.Tx) port.BackupRepo { return tx }),
		Sealer:     oldMaster,
		Clock:      clock.System{},
		IDs:        idGen,
		Blobs:      newBackupBlobStoreFactory(clock.System{}, idGen),
		Codec:      &backupfmt.Codec{IDs: idGen},
		RecCodec:   &backupfmt.RecoveryCodec{IDs: idGen},
		Hub:        ctlHubSnapshotter{db: db, dbPath: dbPath, tmpDir: tmpDir},
		MasterKeys: credDirMasterKeyReader{dir: credDir, ids: idGen},
	}
	if err := mod.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer mod.Stop()

	initRes := callBackupOp(t, mod, api.OpBackupRecoveryKeyInit, &api.BackupRecoveryKeyInitParams{
		Format: "mnemonic",
	}).(api.BackupRecoveryKeyInitResult)
	callBackupOp(t, mod, api.OpBackupRecoveryKeyConfirm, &api.BackupRecoveryKeyConfirmParams{
		PendingID: initRes.PendingID,
		Code:      initRes.Fingerprint[len(initRes.Fingerprint)-8:],
	})

	fsTg := callBackupOp(t, mod, api.OpBackupTargetCreate, &api.BackupTargetCreateParams{
		Name:              "local-fs-fault",
		Kind:              "filesystem",
		Config:            json.RawMessage(`{"path":"` + targetDir + `","prefix":"hub"}`),
		TransferMode:      "hub_relay",
		NetworkScope:      "public",
		ConditionalCreate: "required",
		RetentionLock:     json.RawMessage(`{"mode":"none"}`),
		Enabled:           ptrOf(true),
	}).(api.BackupTargetInfo)

	// Insert a real sealed row (backup_targets.secret_sealed & target_key_sealed) so Verify must AEAD-unseal it.
	s3Tg := callBackupOp(t, mod, api.OpBackupTargetCreate, &api.BackupTargetCreateParams{
		Name:              "sealed-s3-fault",
		Kind:              "s3",
		Config:            json.RawMessage(`{"endpoint":"https://s3.example.com","bucket":"b","region":"us-east-1","prefix":"","addressing":"path"}`),
		Secret:            json.RawMessage(`{"access_key_id":"AKIA1","secret_access_key":"SUPERSECRET-FAULT"}`),
		GenerateTargetKey: true,
		TransferMode:      "hub_relay",
		NetworkScope:      "public",
		ConditionalCreate: "required",
		RetentionLock:     json.RawMessage(`{"mode":"none"}`),
		Enabled:           ptrOf(false),
	}).(api.BackupTargetInfo)

	enTrue := true
	drill := 30
	thresh := 3
	pol := callBackupOp(t, mod, api.OpBackupPolicyCreate, &api.BackupPolicyCreateParams{
		Name:                  "hub-fault-pol",
		SourceKind:            "hub_control",
		SourceSpec:            json.RawMessage(`{}`),
		TargetID:              fsTg.ID,
		ScheduleExpr:          "@daily",
		Timezone:              "UTC",
		MisfirePolicy:         "skip",
		Retention:             json.RawMessage(`{"keep_last":5,"hourly":0,"daily":7,"weekly":0,"monthly":0,"yearly":0,"max_age_days":0,"min_keep":1}`),
		RestoreDrillDays:      &drill,
		FailureAlertThreshold: &thresh,
		Enabled:               &enTrue,
	}).(api.BackupPolicyInfo)

	run := callBackupOp(t, mod, api.OpBackupRunStart, &api.BackupRunStartParams{PolicyID: pol.ID}).(api.BackupRunInfo)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		r := callBackupOp(t, mod, api.OpBackupRunShow, &api.BackupIDParams{ID: run.ID}).(api.BackupRunInfo)
		if r.State == "succeeded" {
			break
		}
		if r.State == "failed" || r.State == "cancelled" {
			t.Fatalf("backup run failed: %+v", r)
		}
		time.Sleep(25 * time.Millisecond)
	}
	snaps := callBackupOp(t, mod, api.OpBackupSnapshotList, &api.BackupSnapshotListParams{PolicyID: pol.ID}).(api.BackupSnapshotListResult)
	if len(snaps.Snapshots) != 1 {
		t.Fatalf("expected 1 snapshot, got %d", len(snaps.Snapshots))
	}
	snapID := snaps.Snapshots[0].ID

	// Case A: DB rename fails -> live TargetDB and live NewMasterKeyOut remain untouched; no stage/prev leftovers.
	caseADir := filepath.Join(root, "case-a")
	_ = os.MkdirAll(caseADir, 0o700)
	liveDB := filepath.Join(caseADir, "ctl.db")
	liveKey := filepath.Join(caseADir, "ctl-master")
	_ = os.WriteFile(liveDB, []byte("old-live-db"), 0o600)
	_ = os.WriteFile(liveKey, []byte("old-live-key"), 0o600)

	_, err = runRestoreHub(ctx, restoreHubOptions{
		FromDir:         targetDir,
		SnapshotID:      snapID,
		MnemonicStdin:   true,
		TargetDB:        liveDB,
		ReplaceExisting: true,
		ConfirmReplace:  replaceConfirmPhrase,
		NewMasterKeyOut: liveKey,
		Stdin:           bytes.NewBufferString(initRes.Carrier),
		renameFile: func(oldpath, newpath string) error {
			if newpath == liveDB {
				return errors.New("injected db rename failure")
			}
			return os.Rename(oldpath, newpath)
		},
	})
	if err == nil || !strings.Contains(err.Error(), "injected db rename failure") {
		t.Fatalf("expected injected db rename failure, got %v", err)
	}
	if got, _ := os.ReadFile(liveDB); string(got) != "old-live-db" {
		t.Fatalf("live DB was modified on failed DB publish: %q", string(got))
	}
	if got, _ := os.ReadFile(liveKey); string(got) != "old-live-key" {
		t.Fatalf("live key was overwritten when DB publish failed: %q", string(got))
	}
	entriesA, _ := os.ReadDir(caseADir)
	for _, e := range entriesA {
		if strings.Contains(e.Name(), ".stage") || strings.Contains(e.Name(), ".prev-") {
			t.Fatalf("unexpected leftover file after failed DB publish: %s", e.Name())
		}
	}

	// Case B: DB rename succeeds, key rename fails -> keyStage and prevKey MUST be preserved
	// and keyStage MUST AEAD-unseal the newly live DB's SealedColumns.
	caseBDir := filepath.Join(root, "case-b")
	_ = os.MkdirAll(caseBDir, 0o700)
	liveDBB := filepath.Join(caseBDir, "ctl.db")
	liveKeyB := filepath.Join(caseBDir, "ctl-master")
	_ = os.WriteFile(liveDBB, []byte("old-live-db-b"), 0o600)
	_ = os.WriteFile(liveKeyB, []byte("old-live-key-b"), 0o600)

	_, err = runRestoreHub(ctx, restoreHubOptions{
		FromDir:         targetDir,
		SnapshotID:      snapID,
		MnemonicStdin:   true,
		TargetDB:        liveDBB,
		ReplaceExisting: true,
		ConfirmReplace:  replaceConfirmPhrase,
		NewMasterKeyOut: liveKeyB,
		Stdin:           bytes.NewBufferString(initRes.Carrier),
		renameFile: func(oldpath, newpath string) error {
			if newpath == liveKeyB {
				return errors.New("injected key rename failure")
			}
			return os.Rename(oldpath, newpath)
		},
	})
	if err == nil || !strings.Contains(err.Error(), "recoverable new master key preserved at") {
		t.Fatalf("expected recoverable key path in error, got %v", err)
	}
	var stageKeyPath, prevKeyPath string
	entriesB, _ := os.ReadDir(caseBDir)
	for _, e := range entriesB {
		if strings.HasPrefix(e.Name(), ".ctl-master-") && strings.HasSuffix(e.Name(), ".stage") {
			stageKeyPath = filepath.Join(caseBDir, e.Name())
		}
		if strings.HasPrefix(e.Name(), ".ctl-master.prev-") {
			prevKeyPath = filepath.Join(caseBDir, e.Name())
		}
	}
	if stageKeyPath == "" || prevKeyPath == "" {
		t.Fatalf("expected both stageKey and prevKey preserved, got stage=%q prev=%q", stageKeyPath, prevKeyPath)
	}
	if gotPrev, _ := os.ReadFile(prevKeyPath); string(gotPrev) != "old-live-key-b" {
		t.Fatalf("prevKey backup content mismatch: %q", string(gotPrev))
	}
	// Prove preserved stageKey actually unseals the live restored DB's sealed row.
	stageRaw, err := os.ReadFile(stageKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	stageMaster, err := masterkey.New(stageRaw, idGen)
	if err != nil {
		t.Fatal(err)
	}
	liveRestoredDB, err := ctlsqlite.Open(liveDBB, stageMaster.ID())
	if err != nil {
		t.Fatal(err)
	}
	defer liveRestoredDB.Close()
	var tgAfter dbackup.Target
	if err := liveRestoredDB.Read(ctx, func(tx port.Tx) error {
		var rerr error
		tgAfter, _, rerr = tx.GetBackupTarget(s3Tg.ID)
		return rerr
	}); err != nil {
		t.Fatal(err)
	}
	plain, err := stageMaster.Open(port.Binding{Table: "backup_targets", Row: s3Tg.ID, Purpose: "backup-target-secret"}, tgAfter.SecretSealed)
	if err != nil || !strings.Contains(string(plain), "SUPERSECRET-FAULT") {
		t.Fatalf("preserved stageKey failed to unseal restored DB row: plain=%q err=%v", string(plain), err)
	}
}

func TestRestoreHubSidecarStashAndPrevKeyCleanup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	_ = os.Chmod(root, 0o700)
	dbDir := filepath.Join(root, "db")
	_ = os.MkdirAll(dbDir, 0o700)
	dbPath := filepath.Join(dbDir, "ctl.db")
	credDir := filepath.Join(root, "creds")
	_ = os.MkdirAll(credDir, 0o700)
	tmpDir := filepath.Join(root, "tmp")
	_ = os.MkdirAll(tmpDir, 0o700)
	targetDir := filepath.Join(root, "backups")
	_ = os.MkdirAll(targetDir, 0o700)
	idGen := ids.Random{Clock: clock.System{}}
	oldRaw := idGen.Secret(masterkey.Size)
	if err := os.WriteFile(filepath.Join(credDir, api.CTLMasterKey), oldRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	oldMaster, err := masterkey.New(oldRaw, idGen)
	if err != nil {
		t.Fatal(err)
	}
	db, err := ctlsqlite.Open(dbPath, oldMaster.ID())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mod := &backup.Module{
		Store:      ctlwiring.View(db, func(tx port.Tx) port.BackupRepo { return tx }),
		Sealer:     oldMaster,
		Clock:      clock.System{},
		IDs:        idGen,
		Blobs:      newBackupBlobStoreFactory(clock.System{}, idGen),
		Codec:      &backupfmt.Codec{IDs: idGen},
		RecCodec:   &backupfmt.RecoveryCodec{IDs: idGen},
		Hub:        ctlHubSnapshotter{db: db, dbPath: dbPath, tmpDir: tmpDir},
		MasterKeys: credDirMasterKeyReader{dir: credDir, ids: idGen},
	}
	if err := mod.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer mod.Stop()
	initRes := callBackupOp(t, mod, api.OpBackupRecoveryKeyInit, &api.BackupRecoveryKeyInitParams{Format: "mnemonic"}).(api.BackupRecoveryKeyInitResult)
	callBackupOp(t, mod, api.OpBackupRecoveryKeyConfirm, &api.BackupRecoveryKeyConfirmParams{PendingID: initRes.PendingID, Code: initRes.Fingerprint[len(initRes.Fingerprint)-8:]})
	fsTg := callBackupOp(t, mod, api.OpBackupTargetCreate, &api.BackupTargetCreateParams{
		Name: "local-fs-sidecar", Kind: "filesystem",
		Config:       json.RawMessage(`{"path":"` + targetDir + `","prefix":"hub"}`),
		TransferMode: "hub_relay", NetworkScope: "public", ConditionalCreate: "required",
		RetentionLock: json.RawMessage(`{"mode":"none"}`), Enabled: ptrOf(true),
	}).(api.BackupTargetInfo)
	enTrue, drill, thresh := true, 30, 3
	pol := callBackupOp(t, mod, api.OpBackupPolicyCreate, &api.BackupPolicyCreateParams{
		Name: "hub-sidecar-pol", SourceKind: "hub_control", SourceSpec: json.RawMessage(`{}`), TargetID: fsTg.ID,
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: "skip",
		Retention:        json.RawMessage(`{"keep_last":5,"hourly":0,"daily":7,"weekly":0,"monthly":0,"yearly":0,"max_age_days":0,"min_keep":1}`),
		RestoreDrillDays: &drill, FailureAlertThreshold: &thresh, Enabled: &enTrue,
	}).(api.BackupPolicyInfo)
	run := callBackupOp(t, mod, api.OpBackupRunStart, &api.BackupRunStartParams{PolicyID: pol.ID}).(api.BackupRunInfo)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		r := callBackupOp(t, mod, api.OpBackupRunShow, &api.BackupIDParams{ID: run.ID}).(api.BackupRunInfo)
		if r.State == "succeeded" {
			break
		}
		if r.State == "failed" || r.State == "cancelled" {
			t.Fatalf("backup run failed: %+v", r)
		}
		time.Sleep(25 * time.Millisecond)
	}
	snaps := callBackupOp(t, mod, api.OpBackupSnapshotList, &api.BackupSnapshotListParams{PolicyID: pol.ID}).(api.BackupSnapshotListResult)
	snapID := snaps.Snapshots[0].ID

	setup := func(name string) (string, string, string) {
		d := filepath.Join(root, name)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		liveDB := filepath.Join(d, "ctl.db")
		liveKey := filepath.Join(d, "ctl-master")
		for p, c := range map[string]string{liveDB: "old-db", liveDB + "-wal": "wal-bytes-that-matter", liveDB + "-shm": "shm-bytes", liveKey: "old-live-key"} {
			if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return d, liveDB, liveKey
	}
	leftovers := func(d string) []string {
		ents, _ := os.ReadDir(d)
		var out []string
		for _, e := range ents {
			if strings.Contains(e.Name(), ".prev-") || strings.Contains(e.Name(), ".stage") {
				out = append(out, e.Name())
			}
		}
		return out
	}
	opts := func(liveDB, liveKey string) restoreHubOptions {
		return restoreHubOptions{
			FromDir: targetDir, SnapshotID: snapID, MnemonicStdin: true,
			TargetDB: liveDB, ReplaceExisting: true, ConfirmReplace: replaceConfirmPhrase,
			NewMasterKeyOut: liveKey, Stdin: bytes.NewBufferString(initRes.Carrier),
		}
	}

	// (a) DB publish fails: WAL/SHM restored byte-for-byte, old key untouched, no staged leftovers.
	dA, dbA, keyA := setup("sidecar-a")
	oA := opts(dbA, keyA)
	oA.renameFile = func(oldpath, newpath string) error {
		if newpath == dbA {
			if _, err := os.Lstat(dbA + "-wal"); err == nil {
				t.Error("WAL sidecar should be stashed aside before the DB rename")
			}
			return errors.New("injected db rename failure")
		}
		return os.Rename(oldpath, newpath)
	}
	if _, err := runRestoreHub(ctx, oA); err == nil || !strings.Contains(err.Error(), "injected db rename failure") {
		t.Fatalf("expected injected db rename failure, got %v", err)
	}
	for p, want := range map[string]string{dbA: "old-db", dbA + "-wal": "wal-bytes-that-matter", dbA + "-shm": "shm-bytes", keyA: "old-live-key"} {
		got, err := os.ReadFile(p)
		if err != nil || string(got) != want {
			t.Fatalf("%s after failed DB publish = %q, %v; want %q", p, got, err, want)
		}
	}
	if l := leftovers(dA); len(l) != 0 {
		t.Fatalf("leftovers after failed DB publish: %v", l)
	}

	// (b) Full success: no .ctl-master.prev-* and no stashed sidecars remain.
	dB, dbB, keyB := setup("sidecar-b")
	if _, err := runRestoreHub(ctx, opts(dbB, keyB)); err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if l := leftovers(dB); len(l) != 0 {
		t.Fatalf("leftovers after successful commit: %v", l)
	}
	if got, _ := os.ReadFile(keyB); string(got) == "old-live-key" {
		t.Fatal("new master key was not published")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if got, err := os.ReadFile(dbB + suffix); err == nil && (string(got) == "wal-bytes-that-matter" || string(got) == "shm-bytes") {
			t.Fatalf("old sidecar %s survived successful publish", dbB+suffix)
		}
	}

	// (c) Key publish fails after DB publish: keyStage and .ctl-master.prev-* kept, old sidecars dropped.
	dC, dbC, keyC := setup("sidecar-c")
	oC := opts(dbC, keyC)
	oC.renameFile = func(oldpath, newpath string) error {
		if newpath == keyC {
			return errors.New("injected key rename failure")
		}
		return os.Rename(oldpath, newpath)
	}
	_, err = runRestoreHub(ctx, oC)
	if err == nil || !strings.Contains(err.Error(), "recoverable new master key preserved at") || !strings.Contains(err.Error(), "previous master key backup preserved at") {
		t.Fatalf("expected recoverable paths in error, got %v", err)
	}
	var stage, prev bool
	ents, _ := os.ReadDir(dC)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".ctl-master-") && strings.HasSuffix(e.Name(), ".stage") {
			stage = true
		}
		if strings.HasPrefix(e.Name(), ".ctl-master.prev-") {
			prev = true
			if got, _ := os.ReadFile(filepath.Join(dC, e.Name())); string(got) != "old-live-key" {
				t.Fatalf("prev key backup content = %q", got)
			}
		}
		if strings.HasPrefix(e.Name(), ".wal.prev-") || strings.HasPrefix(e.Name(), ".shm.prev-") || strings.Contains(e.Name(), ".ctl-db-") {
			t.Fatalf("unexpected leftover after key publish failure: %s", e.Name())
		}
	}
	if !stage || !prev {
		t.Fatalf("expected keyStage and prevKey preserved, stage=%v prev=%v", stage, prev)
	}
}
