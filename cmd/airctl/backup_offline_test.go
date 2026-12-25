package main

import (
	"bytes"
	"context"
	"encoding/json"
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
