package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
)

func (m *Module) startPolicyRunAsync(ctx context.Context, p dbackup.Policy, tg dbackup.Target, trigger dbackup.TriggerKind, scheduledFor *int64) (dbackup.Run, error) {
	if !tg.Enabled {
		return dbackup.Run{}, fault.New(fault.Conflict, "backup target %q is disabled", tg.Name)
	}
	if p.SourceKind != dbackup.SourceHubControl {
		if dbackup.IsHubLocalPolicy(p, m.hubNodeID()) {
			spec, err := dbackup.ParseSourceSpec(p.SourceKind, p.SourceSpecJSON)
			if err != nil {
				return dbackup.Run{}, err
			}
			run, _, err := m.startLocalHostBackupAsync(ctx, p, tg, trigger, scheduledFor, spec)
			return run, err
		}
		run, _, err := m.startSpokePolicyRunAsync(ctx, p, tg, trigger, scheduledFor, "")
		return run, err
	}

	now := m.Clock.Now().Unix()
	runID := m.IDs.New()
	leaseToken := m.IDs.Token()
	pid := p.ID
	run := dbackup.Run{
		ID:           runID,
		PolicyID:     &pid,
		PolicyName:   p.Name,
		NodeID:       p.NodeID,
		TriggerKind:  trigger,
		ScheduledFor: scheduledFor,
		State:        dbackup.RunPending,
		LeaseToken:   leaseToken,
		CreatedAt:    now,
	}

	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		if err := r.InsertBackupRun(run); err != nil {
			return err
		}
		ok, err := r.AcquireBackupLease(dbackup.Lease{
			PolicyID:    p.ID,
			RunID:       runID,
			LeaseToken:  leaseToken,
			LeasedUntil: now + int64(leaseDuration.Seconds()),
		})
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.Conflict, "policy %q already has an active run", p.Name)
		}
		return nil
	}); err != nil {
		return dbackup.Run{}, err
	}

	parent := m.sched.baseContext()

	runCtx, cancel := context.WithCancel(parent)
	if !m.trackInflightStart(runID, cancel) {
		cancel()
		fin := m.Clock.Now().Unix()
		_ = m.writeCleanup(func(r port.BackupRepo) error {
			_, _ = r.TransitionBackupRun(runID, leaseToken, dbackup.EventCancel, runPatch(nil, &fin, 0, "stopping", "backup module is stopping"))
			return r.ReleaseBackupLease(p.ID, leaseToken)
		})
		return dbackup.Run{}, fault.New(fault.Conflict, "backup module is stopping")
	}
	go func() {
		defer m.trackInflightEnd(runID)
		defer cancel()
		m.executeHubBackup(runCtx, p, tg, run)
	}()
	return run, nil
}

// executeHubBackup runs the procedural Hub self-backup pipeline with a reverse
// rollback stack. No Sealer.Open, compression, encryption, or network I/O ever
// runs inside a SQLite write transaction.
func (m *Module) executeHubBackup(ctx context.Context, p dbackup.Policy, tg dbackup.Target, run dbackup.Run) {
	var rollbacks []func()
	runRollbacks := func() {
		for i := len(rollbacks) - 1; i >= 0; i-- {
			rollbacks[i]()
		}
	}

	renewDone := make(chan struct{})
	var closeRenewOnce sync.Once
	stopRenew := func() { closeRenewOnce.Do(func() { close(renewDone) }) }
	defer stopRenew()

	failRun := func(code string, err error) {
		stopRenew()
		runRollbacks()
		fin := m.Clock.Now().Unix()
		st := dbackup.RunFailed
		ev := dbackup.EventFail
		if errors.Is(err, context.Canceled) {
			st = dbackup.RunCancelled
			ev = dbackup.EventCancel
			code = "cancelled"
		}
		detail := ""
		if err != nil {
			detail = err.Error()
		}
		consecutive := 0
		_ = m.writeCleanup(func(r port.BackupRepo) error {
			_, _ = r.TransitionBackupRun(run.ID, run.LeaseToken, ev, runPatch(nil, &fin, 0, code, detail))
			if st == dbackup.RunFailed {
				if cur, ok, _ := r.GetBackupPolicy(p.ID); ok {
					consecutive = cur.ConsecutiveFailures + 1
					_ = r.UpdateBackupPolicyAfterRun(p.ID, fin, cur.NextRunAt, consecutive, cur.ChainHeadSHA256, fin)
				}
			}
			return r.ReleaseBackupLease(p.ID, run.LeaseToken)
		})
		if st == dbackup.RunFailed {
			m.emitRunFailed(ctx, p, tg, consecutive, code, detail)
		}
		m.recordAudit(ctx, "backup-hub", "system", "backup.run.finish", run.ID, string(st), code,
			formatAuditDetail("policy=%s trigger=%s err=%s", p.Name, run.TriggerKind, detail))
	}

	// Fast-path: if cancellation was requested before execution began (e.g.
	// reconciled in trackInflightStart), transition directly to cancelled
	// without spawning a renewal goroutine or performing I/O.
	if err := ctx.Err(); err != nil {
		failRun("cancelled", err)
		return
	}

	startUnix := m.Clock.Now().Unix()
	_ = m.Store.Write(ctx, func(r port.BackupRepo) error {
		_, err := r.TransitionBackupRun(run.ID, run.LeaseToken, dbackup.EventStart, runPatch(&startUnix, nil, 0, "", ""))
		return err
	})

	// Lease renewal ticker while this run is in flight.
	go func() {
		t := time.NewTicker(leaseRenewEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-renewDone:
				return
			case <-t.C:
				until := m.Clock.Now().Unix() + int64(leaseDuration.Seconds())
				_ = m.writeCleanup(func(r port.BackupRepo) error {
					_, err := r.RenewBackupLease(p.ID, run.LeaseToken, until)
					return err
				})
			}
		}
	}()

	// 1. Preflight: Recovery Key active, statfs >= 2.5 * (ctl.db + wal).
	var recKey dbackup.RecoveryKey
	var hasRecKey bool
	var chainHead string
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		recKey, hasRecKey, err = r.ActiveRecoveryKey()
		if err != nil {
			return err
		}
		if cur, ok, err := r.GetBackupPolicy(p.ID); err != nil {
			return err
		} else if ok {
			chainHead = cur.ChainHeadSHA256
		}
		return nil
	}); err != nil {
		failRun("preflight_failed", err)
		return
	}
	if !hasRecKey {
		failRun("no_recovery_key", errors.New("no active recovery key"))
		return
	}
	if m.Hub == nil || m.Codec == nil || m.Blobs == nil || m.MasterKeys == nil {
		failRun("not_configured", errors.New("hub backup dependencies not wired"))
		return
	}

	dbSize, err := m.Hub.DBSizeBytes()
	if err != nil {
		failRun("preflight_failed", err)
		return
	}
	tmpDir, err := m.hubTempDir()
	if err != nil {
		failRun("temp_dir_unconfigured", err)
		return
	}
	avail, err := m.Hub.AvailableBytes(tmpDir)
	if err != nil {
		failRun("preflight_failed", err)
		return
	}
	// Require >= 2.5 * dbSize.
	if avail < (dbSize*5)/2 {
		failRun("insufficient_space", fmt.Errorf("temp dir available %d bytes < required %d bytes", avail, (dbSize*5)/2))
		return
	}

	// 2. Snapshot ctl.db via VACUUM INTO.
	snapPath := filepath.Join(tmpDir, fmt.Sprintf("ctl-snap-%s.db", run.ID))
	rollbacks = append(rollbacks, func() { _ = os.Remove(snapPath) })
	if err := m.Hub.Snapshot(ctx, snapPath); err != nil {
		failRun("snapshot_failed", err)
		return
	}

	// 3. LocalVerify: integrity_check, foreign_key_check, schema_identity, audit chain.
	dbInfo, err := m.Hub.VerifySnapshotDB(ctx, snapPath)
	if err != nil {
		failRun("local_verify_failed", err)
		return
	}

	// 4. Seal: read ctl-master matching snapshot meta.master_key_id (refuses unpromoted rotation).
	masterRaw, err := m.MasterKeys.ReadForBackup(dbInfo.MasterKeyID)
	if err != nil {
		failRun("master_key_unavailable", err)
		return
	}
	defer clear(masterRaw)

	// Open target BlobStore outside any DB write tx.
	cap, err := m.authorizeHubTarget(tg, scopeHubSelf{})
	if err != nil {
		failRun(classifyBlobErrorCode(err), err)
		return
	}
	store, err := m.openTargetStore(ctx, cap)
	if err != nil {
		failRun(classifyBlobErrorCode(err), err)
		return
	}

	prefix, err := dbackup.TargetPrefix(tg)
	if err != nil {
		failRun("invalid_target", err)
		return
	}
	snapshotID := m.IDs.New()
	createdAt := m.Clock.Now().Unix()
	objectKey, manifestKey, _ := dbackup.ObjectKeys(prefix, dbInfo.InstallationID, p.ID, snapshotID, createdAt)

	// 5. Stream: tar -> zstd -> aeadstream -> BlobStore.PutStream (CreateOnly).
	tarR, tarW := io.Pipe()
	encR, encW := io.Pipe()

	tarErrCh := make(chan error, 1)
	go func() {
		err := writeHubTar(tarW, snapPath, m.Hub.ServiceConfigPath(), dbInfo.AuditAnchor)
		_ = tarW.CloseWithError(err)
		tarErrCh <- err
	}()

	type encOutcome struct {
		res port.HubEncodeResult
		err error
	}
	encCh := make(chan encOutcome, 1)
	go func() {
		res, err := m.Codec.EncodeHubStream(encW, tarR, port.HubEncodeParams{
			SnapshotID:     snapshotID,
			PolicyID:       p.ID,
			CreatedAt:      createdAt,
			InstallationID: dbInfo.InstallationID,
			SchemaIdentity: dbInfo.SchemaIdentity,
			AuditAnchor:    dbInfo.AuditAnchor,
			RecoveryPub:    recKey.PubX25519,
			RecoveryFP:     recKey.Fingerprint,
			MasterKeyRaw:   masterRaw,
			MasterKeyID:    dbInfo.MasterKeyID,
		})
		_ = encW.CloseWithError(err)
		encCh <- encOutcome{res: res, err: err}
	}()

	putOpts := m.buildPutOptions(tg)
	if capErr := checkCreateOnlyCapability(store, putOpts); capErr != nil {
		_ = encR.Close()
		_ = tarR.Close()
		<-tarErrCh
		<-encCh
		failRun(classifyBlobErrorCode(capErr), capErr)
		return
	}
	putMeta, putErr := store.PutStream(ctx, objectKey, encR, putOpts)
	_ = encR.Close()
	_ = tarR.Close()
	tarErr := <-tarErrCh
	encOut := <-encCh

	if putErr != nil {
		failRun(classifyBlobErrorCode(putErr), putErr)
		return
	}
	// Immediately register rollback for uploaded .acbk so any subsequent failure cleans up remote orphans.
	rollbacks = append(rollbacks, func() { _ = m.deleteBlobBounded(store, objectKey) })
	if tarErr != nil {
		failRun("tar_failed", tarErr)
		return
	}
	if encOut.err != nil {
		failRun("encode_failed", encOut.err)
		return
	}
	_ = putMeta

	// 6. Commit: Head verify size, upload manifest, persist in single DB write tx.
	headMeta, found, err := store.Head(ctx, objectKey)
	if err != nil || !found || headMeta.Size != encOut.res.CiphertextBytes {
		failRun("commit_verify_failed", fmt.Errorf("head mismatch: found=%v size=%d want=%d err=%v", found, headMeta.Size, encOut.res.CiphertextBytes, err))
		return
	}

	prevManifest := chainHead
	if prevManifest == "" {
		prevManifest = hashchain.Genesis
	}
	manifest := port.ACBKManifest{
		SnapshotID:         snapshotID,
		PolicyID:           p.ID,
		ObjectKey:          objectKey,
		HeaderSHA256:       encOut.res.HeaderSHA256,
		PayloadSHA256:      encOut.res.PayloadSHA256,
		CiphertextSHA256:   encOut.res.CiphertextSHA256,
		CiphertextBytes:    encOut.res.CiphertextBytes,
		CreatedAt:          createdAt,
		PrevManifestSHA256: prevManifest,
	}
	manifestBytes, manifestSHA, err := m.Codec.MarshalManifest(manifest)
	if err != nil {
		failRun("manifest_marshal_failed", err)
		return
	}
	if _, err := store.PutStream(ctx, manifestKey, bytes.NewReader(manifestBytes), putOpts); err != nil {
		failRun(classifyBlobErrorCode(err), err)
		return
	}
	rollbacks = append(rollbacks, func() { _ = m.deleteBlobBounded(store, manifestKey) })

	finUnix := m.Clock.Now().Unix()
	recFP := recKey.Fingerprint
	snap := dbackup.Snapshot{
		ID:                 snapshotID,
		PolicyID:           p.ID,
		TargetID:           tg.ID,
		RunID:              run.ID,
		ObjectKey:          objectKey,
		ManifestKey:        manifestKey,
		ManifestSHA256:     manifestSHA,
		PrevManifestSHA256: prevManifest,
		CiphertextSHA256:   encOut.res.CiphertextSHA256,
		CiphertextBytes:    encOut.res.CiphertextBytes,
		EnvelopeKind:       dbackup.EnvelopeRecoveryX25519,
		RecoveryKeyFP:      &recFP,
		VerifyState:        dbackup.VerifyUnverified,
		CreatedAt:          createdAt,
	}

	_ = os.Remove(snapPath)

	if err := m.writeCleanup(func(r port.BackupRepo) error {
		ok, err := r.TransitionBackupRun(run.ID, run.LeaseToken, dbackup.EventSucceed, runPatch(nil, &finUnix, encOut.res.CiphertextBytes, "", ""))
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("backup lease lost before commit")
		}
		if err := r.InsertBackupSnapshot(snap); err != nil {
			return err
		}
		if cur, found, err := r.GetBackupPolicy(p.ID); err == nil && found {
			if err := r.UpdateBackupPolicyAfterRun(p.ID, finUnix, cur.NextRunAt, 0, manifestSHA, finUnix); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		failRun("commit_failed", err)
		return
	}
	// DB commit succeeded; discard remote object rollbacks.
	rollbacks = nil
	m.resolveRunAlerts(ctx, p.ID, tg.ID)
	m.recordAudit(ctx, "backup-hub", "system", "backup.run.finish", run.ID, "ok", "",
		formatAuditDetail("policy=%s snapshot=%s bytes=%d", p.Name, snap.ID, encOut.res.CiphertextBytes))

	// 7. Retain: evaluate retention and execute atomic deletion order while holding the policy lease.
	m.applyRetention(ctx, p, tg, store, prefix, dbInfo.InstallationID)

	stopRenew()
	_ = m.writeCleanup(func(r port.BackupRepo) error {
		return r.ReleaseBackupLease(p.ID, run.LeaseToken)
	})
}

func (m *Module) applyRetention(ctx context.Context, p dbackup.Policy, tg dbackup.Target, store port.BlobStore, prefix, installationID string) {
	retPol, err := dbackup.ParseRetentionPolicy(p.RetentionJSON)
	if err != nil {
		slog.Warn("backup retention skipped: invalid retention policy",
			"event", "retention_config_invalid",
			"policy_id", p.ID,
			"target_id", tg.ID,
			"error", redact.Line(err.Error()),
		)
		return
	}
	loc, err := time.LoadLocation(p.Timezone)
	if err != nil {
		slog.Warn("backup retention skipped: invalid timezone",
			"event", "retention_tz_invalid",
			"policy_id", p.ID,
			"target_id", tg.ID,
			"timezone", p.Timezone,
			"error", redact.Line(err.Error()),
		)
		return
	}
	var snaps []dbackup.Snapshot
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		snaps, err = r.ListBackupSnapshots(p.ID, false)
		return err
	}); err != nil {
		slog.Warn("backup retention skipped: list snapshots failed",
			"event", "retention_list_failed",
			"policy_id", p.ID,
			"target_id", tg.ID,
			"error", redact.Line(err.Error()),
		)
		return
	}
	targetSnaps := filterSnapshotsByTarget(snaps, tg.ID)
	dec, err := dbackup.Evaluate(targetSnaps, m.Clock.Now(), retPol, loc)
	if err != nil {
		slog.Warn("backup retention evaluate failed",
			"event", "retention_eval_failed",
			"policy_id", p.ID,
			"target_id", tg.ID,
			"error", redact.Line(err.Error()),
		)
		return
	}
	if len(dec.Delete) == 0 {
		return
	}
	blocked := 0
	for _, s := range dec.Delete {
		err := m.deleteSnapshotAtomic(ctx, store, s, prefix, installationID, "retention")
		if err == nil {
			m.recordAudit(ctx, "backup-retention", "system", "backup.snapshot.prune", s.ID, "ok", "",
				formatAuditDetail("policy=%s reason=retention", p.Name))
			continue
		}
		if errors.Is(err, port.ErrBlobLocked) {
			blocked++
			m.retentionBlockedTotal.Add(1)
			m.logger().Warn("backup retention blocked by object lock",
				"event", "retention_blocked",
				"policy_id", p.ID,
				"policy_name", p.Name,
				"target_id", tg.ID,
				"snapshot_id", s.ID,
				"object_key", s.ObjectKey,
				"error", redact.Line(err.Error()),
			)
			m.emitRetentionBlocked(ctx, p, tg, s.ID, err)
			m.recordAudit(ctx, "backup-retention", "system", "backup.retention.blocked", s.ID, "blocked", "retention_blocked",
				formatAuditDetail("policy=%s target=%s err=%v", p.Name, tg.ID, err))
			continue
		}
		m.logger().Warn("backup retention delete failed",
			"event", "retention_delete_failed",
			"policy_id", p.ID,
			"policy_name", p.Name,
			"target_id", tg.ID,
			"snapshot_id", s.ID,
			"object_key", s.ObjectKey,
			"error", redact.Line(err.Error()),
		)
		m.recordAudit(ctx, "backup-retention", "system", "backup.snapshot.prune", s.ID, "error", "retention_delete_failed",
			formatAuditDetail("policy=%s target=%s err=%v", p.Name, tg.ID, err))
	}
	if blocked == 0 {
		m.resolveRetentionBlocked(ctx, p.ID)
	}
}

// deleteSnapshotAtomic enforces the strict 3-step deletion order:
// 1. Delete .acbk object (if ErrBlobLocked -> abort without writing tombstone).
// 2. Write tombstone JSON.
// 3. Delete .manifest.json and mark deleted_at + tombstone_key in DB.
func (m *Module) deleteSnapshotAtomic(ctx context.Context, store port.BlobStore, s dbackup.Snapshot, prefix, installationID, reason string) error {
	if err := store.Delete(ctx, s.ObjectKey); err != nil {
		if errors.Is(err, port.ErrBlobLocked) {
			return err
		}
		return err
	}
	now := m.Clock.Now().Unix()
	_, _, tombKey := dbackup.ObjectKeys(prefix, installationID, s.PolicyID, s.ID, s.CreatedAt)
	tombBytes, err := m.Codec.MarshalTombstone(port.ACBKTombstone{
		SnapshotID:         s.ID,
		PolicyID:           s.PolicyID,
		ManifestSHA256:     s.ManifestSHA256,
		PrevManifestSHA256: s.PrevManifestSHA256,
		Reason:             reason,
		DeletedAt:          now,
	})
	if err != nil {
		return err
	}
	if _, err := store.PutStream(ctx, tombKey, bytes.NewReader(tombBytes), port.PutOptions{CreateOnly: false}); err != nil {
		return err
	}
	if err := store.Delete(ctx, s.ManifestKey); err != nil {
		return err
	}
	return m.Store.Write(ctx, func(r port.BackupRepo) error {
		return r.MarkBackupSnapshotDeleted(s.ID, now, tombKey)
	})
}

func writeHubTar(w io.Writer, dbPath, serviceCfgPath string, anchor port.AuditAnchor) error {
	tw := tar.NewWriter(w)
	addFile := func(diskPath, tarName string, optional bool) error {
		if diskPath == "" {
			if optional {
				return nil
			}
			return fmt.Errorf("missing required file %s", tarName)
		}
		f, err := os.Open(diskPath)
		if err != nil {
			if optional && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:    tarName,
			Mode:    0o600,
			Size:    st.Size(),
			ModTime: time.Unix(0, 0).UTC(),
		}); err != nil {
			return err
		}
		_, err = io.Copy(tw, f)
		return err
	}
	if err := addFile(dbPath, "ctl.db", false); err != nil {
		return err
	}
	if err := addFile(serviceCfgPath, "ctl-service.json", true); err != nil {
		return err
	}
	anchorBytes, err := json.Marshal(anchor)
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:    "audit-anchor.json",
		Mode:    0o600,
		Size:    int64(len(anchorBytes)),
		ModTime: time.Unix(0, 0).UTC(),
	}); err != nil {
		return err
	}
	if _, err := tw.Write(anchorBytes); err != nil {
		return err
	}
	return tw.Close()
}

func classifyBlobErrorCode(err error) string {
	switch {
	case errors.Is(err, port.ErrBlobPrecondition):
		return "object_exists_mismatch"
	case errors.Is(err, port.ErrBlobLocked):
		return "retention_blocked"
	case errors.Is(err, port.ErrBlobCorrupt):
		return "corrupt"
	case errors.Is(err, port.ErrBlobTransient):
		return "target_unavailable"
	case errors.Is(err, port.ErrBlobPermanent):
		return "target_permanent_error"
	default:
		return "backup_failed"
	}
}
