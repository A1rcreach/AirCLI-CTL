package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
)

// ExecutionDriver is the symmetric local-vs-Spoke execution contract for
// service backup and restore operations.
type ExecutionDriver[Req, Res any] interface {
	Execute(ctx context.Context, req Req) (Res, error)
}

// ExecutionRouter symmetrically dispatches a resolved service operation to
// either the local host driver or the remote Spoke relay driver.
type ExecutionRouter[Req, Res any] struct {
	useLocal func(Req) bool
	local    ExecutionDriver[Req, Res]
	remote   ExecutionDriver[Req, Res]
}

func (r ExecutionRouter[Req, Res]) Route(ctx context.Context, req Req) (Res, error) {
	if r.useLocal(req) {
		return r.local.Execute(ctx, req)
	}
	return r.remote.Execute(ctx, req)
}

func (m *Module) isLocalNode(nodeID string) bool {
	if nodeID == "" || nodeID == dn.LocalNodeID {
		return true
	}
	if m.LocalNodeID != nil && m.LocalNodeID() == nodeID {
		return true
	}
	return false
}

type resolvedServiceBackup struct {
	policy         dbackup.Policy
	target         dbackup.Target
	installationID string
	spec           dbackup.SourceSpec
}

type localBackupOutcome struct {
	res port.ServiceBackupResult
	err error
}

// startLocalHostBackupAsync runs a Hub-local non-hub_control policy
// (service_docker, service_systemd_dir, host_paths) through the unified async
// lifecycle: lease acquisition + periodic renewal, inflight/cancel tracking,
// reverse remote-object rollback on failure, fresh policy NextRunAt commit,
// alert/audit convergence, and post-commit retention.
func (m *Module) startLocalHostBackupAsync(
	ctx context.Context,
	p dbackup.Policy,
	tg dbackup.Target,
	trigger dbackup.TriggerKind,
	scheduledFor *int64,
	spec dbackup.SourceSpec,
) (dbackup.Run, <-chan localBackupOutcome, error) {
	if !tg.Enabled {
		return dbackup.Run{}, nil, fault.New(fault.Conflict, "backup target %q is disabled", tg.Name)
	}
	if m.HostStream == nil {
		return dbackup.Run{}, nil, fault.New(fault.Internal, "host backup streamer is not configured")
	}
	if len(tg.TargetKeySealed) == 0 {
		return dbackup.Run{}, nil, fault.New(fault.Conflict, "backup target %q has no target_key_sealed", tg.Name)
	}

	var instID string
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		instID, err = r.InstallationID()
		return err
	}); err != nil {
		return dbackup.Run{}, nil, err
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
		return dbackup.Run{}, nil, err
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
		return dbackup.Run{}, nil, fault.New(fault.Conflict, "backup module is stopping")
	}

	doneCh := make(chan localBackupOutcome, 1)
	go func() {
		defer m.trackInflightEnd(runID)
		defer cancel()
		res, err := m.executeLocalHostBackup(runCtx, p, tg, run, instID, spec)
		doneCh <- localBackupOutcome{res: res, err: err}
		close(doneCh)
	}()
	return run, doneCh, nil
}

func (m *Module) executeLocalHostBackup(
	ctx context.Context,
	pol dbackup.Policy,
	tg dbackup.Target,
	run dbackup.Run,
	instID string,
	spec dbackup.SourceSpec,
) (port.ServiceBackupResult, error) {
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

	failLocal := func(code string, err error) (port.ServiceBackupResult, error) {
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
				if cur, ok, _ := r.GetBackupPolicy(pol.ID); ok {
					consecutive = cur.ConsecutiveFailures + 1
					_ = r.UpdateBackupPolicyAfterRun(pol.ID, fin, cur.NextRunAt, consecutive, cur.ChainHeadSHA256, fin)
				}
			}
			return r.ReleaseBackupLease(pol.ID, run.LeaseToken)
		})
		if st == dbackup.RunFailed {
			m.emitRunFailed(ctx, pol, tg, consecutive, code, detail)
		}
		m.recordAudit(ctx, "backup-local", "system", "backup.run.finish", run.ID, string(st), code,
			formatAuditDetail("policy=%s trigger=%s err=%s", pol.Name, run.TriggerKind, detail))
		return port.ServiceBackupResult{}, err
	}

	if err := ctx.Err(); err != nil {
		return failLocal("cancelled", err)
	}

	startUnix := m.Clock.Now().Unix()
	_ = m.Store.Write(ctx, func(r port.BackupRepo) error {
		_, err := r.TransitionBackupRun(run.ID, run.LeaseToken, dbackup.EventStart, runPatch(&startUnix, nil, 0, "", ""))
		return err
	})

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
					_, err := r.RenewBackupLease(pol.ID, run.LeaseToken, until)
					return err
				})
			}
		}
	}()

	var chainHead string
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		if cur, ok, err := r.GetBackupPolicy(pol.ID); err != nil {
			return err
		} else if ok {
			chainHead = cur.ChainHeadSHA256
		}
		return nil
	}); err != nil {
		return failLocal("preflight_failed", err)
	}

	prefix, err := dbackup.TargetPrefix(tg)
	if err != nil {
		return failLocal("invalid_target", err)
	}
	targetKey, err := m.Sealer.Open(port.Binding{Table: "backup_targets", Row: tg.ID, Purpose: "backup-target-key"}, tg.TargetKeySealed)
	if err != nil {
		return failLocal("target_key_failed", fmt.Errorf("open target_key_sealed: %w", err))
	}
	defer clear(targetKey)

	cap, err := m.authorizeHubTarget(tg, scopePolicy{pol: pol})
	if err != nil {
		return failLocal(classifyBlobErrorCode(err), err)
	}
	bs, err := m.openTargetStore(ctx, cap)
	if err != nil {
		return failLocal(classifyBlobErrorCode(err), err)
	}
	putOpts := m.buildPutOptions(tg)
	if err := port.CheckCreateOnly(bs, putOpts); err != nil {
		return failLocal(classifyBlobErrorCode(err), err)
	}

	hostStream, err := m.HostStream.StreamBackup(ctx, port.HostBackupStreamRequest{
		SourceKind:  string(pol.SourceKind),
		ServiceName: spec.ServiceName,
		Mounts:      spec.Mounts,
		Paths:       spec.Paths,
	})
	if err != nil {
		return failLocal("host_stream_failed", err)
	}
	defer hostStream.Close()

	nodeID := dn.LocalNodeID
	if pol.NodeID != nil && *pol.NodeID != "" {
		nodeID = *pol.NodeID
	}
	now := m.Clock.Now().Unix()
	snapshotID := m.IDs.New()
	objectKey, manifestKey, _ := dbackup.ObjectKeys(prefix, instID, pol.ID, snapshotID, now)
	var encRes port.HubEncodeResult
	outcome := pipeTransfer(
		ctx,
		func(_ context.Context, pw *io.PipeWriter) error {
			var eerr error
			encRes, eerr = m.Codec.EncodeServiceStream(pw, hostStream, port.ServiceEncodeParams{
				SnapshotID:     snapshotID,
				PolicyID:       pol.ID,
				SourceKind:     string(pol.SourceKind),
				NodeID:         nodeID,
				CreatedAt:      now,
				InstallationID: instID,
				TargetKey:      targetKey,
			})
			return eerr
		},
		func(cctx context.Context, pr *io.PipeReader) error {
			_, err := bs.PutStream(cctx, objectKey, pr, putOpts)
			return err
		},
	)
	switch outcome.Side {
	case pipeProducerFailed:
		return failLocal("encode_failed", outcome.Err)
	case pipeConsumerFailed:
		return failLocal("upload_failed", outcome.Err)
	}
	rollbacks = append(rollbacks, func() { _ = m.deleteBlobBounded(bs, objectKey) })

	prevSHA := chainHead
	if prevSHA == "" {
		prevSHA = hashchain.Genesis
	}
	manifest := port.ACBKManifest{
		SnapshotID:         snapshotID,
		PolicyID:           pol.ID,
		ObjectKey:          objectKey,
		HeaderSHA256:       encRes.HeaderSHA256,
		PayloadSHA256:      encRes.PayloadSHA256,
		CiphertextSHA256:   encRes.CiphertextSHA256,
		CiphertextBytes:    encRes.CiphertextBytes,
		CreatedAt:          now,
		PrevManifestSHA256: prevSHA,
	}
	manifestBytes, manifestSHA, err := m.Codec.MarshalManifest(manifest)
	if err != nil {
		return failLocal("manifest_marshal_failed", err)
	}
	if _, err := bs.PutStream(ctx, manifestKey, bytes.NewReader(manifestBytes), putOpts); err != nil {
		return failLocal("manifest_upload_failed", err)
	}
	rollbacks = append(rollbacks, func() { _ = m.deleteBlobBounded(bs, manifestKey) })

	fin := m.Clock.Now().Unix()
	snap := dbackup.Snapshot{
		ID:                 snapshotID,
		PolicyID:           pol.ID,
		TargetID:           tg.ID,
		RunID:              run.ID,
		ObjectKey:          objectKey,
		ManifestKey:        manifestKey,
		ManifestSHA256:     manifestSHA,
		PrevManifestSHA256: prevSHA,
		CiphertextSHA256:   encRes.CiphertextSHA256,
		CiphertextBytes:    encRes.CiphertextBytes,
		EnvelopeKind:       dbackup.EnvelopeTargetKey,
		VerifyState:        dbackup.VerifyUnverified,
		CreatedAt:          fin,
	}
	if err := m.writeCleanup(func(r port.BackupRepo) error {
		ok, err := r.TransitionBackupRun(run.ID, run.LeaseToken, dbackup.EventSucceed, runPatch(nil, &fin, encRes.CiphertextBytes, "", ""))
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("backup lease lost before commit")
		}
		if err := r.InsertBackupSnapshot(snap); err != nil {
			return err
		}
		if cur, found, err := r.GetBackupPolicy(pol.ID); err != nil {
			return err
		} else if found {
			if err := r.UpdateBackupPolicyAfterRun(pol.ID, fin, cur.NextRunAt, 0, manifestSHA, fin); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return failLocal("commit_failed", err)
	}
	rollbacks = nil
	m.resolveRunAlerts(ctx, pol.ID, tg.ID)
	m.recordAudit(ctx, "backup-local", "system", "backup.run.finish", run.ID, "ok", "",
		formatAuditDetail("policy=%s snapshot=%s bytes=%d", pol.Name, snap.ID, encRes.CiphertextBytes))

	m.applyRetention(ctx, pol, tg, bs, prefix, instID)

	stopRenew()
	_ = m.writeCleanup(func(r port.BackupRepo) error {
		return r.ReleaseBackupLease(pol.ID, run.LeaseToken)
	})
	return port.ServiceBackupResult{
		RunID:           run.ID,
		SnapshotID:      snapshotID,
		ObjectKey:       objectKey,
		CiphertextBytes: encRes.CiphertextBytes,
	}, nil
}

type localServiceBackupDriver struct{ m *Module }

func (d localServiceBackupDriver) Execute(ctx context.Context, in resolvedServiceBackup) (port.ServiceBackupResult, error) {
	m := d.m
	run, doneCh, err := m.startLocalHostBackupAsync(ctx, in.policy, in.target, dbackup.TriggerManual, nil, in.spec)
	if err != nil {
		return port.ServiceBackupResult{}, err
	}
	select {
	case out := <-doneCh:
		return out.res, out.err
	case <-ctx.Done():
		m.spokes.cancelRun(run.ID)
		return port.ServiceBackupResult{}, ctx.Err()
	}
}

type spokeServiceBackupDriver struct{ m *Module }

func (d spokeServiceBackupDriver) Execute(ctx context.Context, in resolvedServiceBackup) (port.ServiceBackupResult, error) {
	m := d.m
	specBytes, _ := json.Marshal(in.spec)
	run, doneCh, err := m.startSpokePolicyRunAsync(ctx, in.policy, in.target, dbackup.TriggerManual, nil, string(specBytes))
	if err != nil {
		return port.ServiceBackupResult{}, err
	}
	select {
	case err := <-doneCh:
		if err != nil {
			return port.ServiceBackupResult{}, err
		}
		var snap dbackup.Snapshot
		_ = m.Store.Read(ctx, func(r port.BackupRepo) error {
			snaps, err := r.ListBackupSnapshots(in.policy.ID, false)
			if err != nil {
				return err
			}
			for _, s := range snaps {
				if s.RunID == run.ID {
					snap = s
					break
				}
			}
			return nil
		})
		return port.ServiceBackupResult{
			RunID:           run.ID,
			SnapshotID:      snap.ID,
			ObjectKey:       snap.ObjectKey,
			CiphertextBytes: snap.CiphertextBytes,
		}, nil
	case <-ctx.Done():
		m.cancelSpokeWorkEntry(run.ID)
		return port.ServiceBackupResult{}, ctx.Err()
	}
}

// RunServiceBackup implements port.ServiceBackupRunner: executes a manual ACBK
// backup for a service through its configured backup policy.
func (m *Module) RunServiceBackup(ctx context.Context, req port.ServiceBackupRequest) (port.ServiceBackupResult, error) {
	if req.PolicyID == "" {
		return port.ServiceBackupResult{}, fault.New(fault.Invalid, "policy_id is required for service.backup")
	}
	var pol dbackup.Policy
	var tg dbackup.Target
	var instID string
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var ok bool
		var err error
		pol, ok, err = r.GetBackupPolicy(req.PolicyID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "backup policy %q not found", req.PolicyID)
		}
		tg, ok, err = r.GetBackupTarget(pol.TargetID)
		if err != nil || !ok {
			return fault.New(fault.NotFound, "backup target %q not found", pol.TargetID)
		}
		instID, err = r.InstallationID()
		return err
	}); err != nil {
		return port.ServiceBackupResult{}, err
	}
	if !tg.Enabled {
		return port.ServiceBackupResult{}, fault.New(fault.Conflict, "backup target %q is disabled", tg.Name)
	}
	if len(tg.TargetKeySealed) == 0 {
		return port.ServiceBackupResult{}, fault.New(fault.Conflict, "backup target %q has no target_key_sealed", tg.Name)
	}
	if pol.SourceKind != dbackup.SourceServiceDocker && pol.SourceKind != dbackup.SourceServiceSystemdDir {
		return port.ServiceBackupResult{}, fault.New(fault.Invalid, "policy %q has source_kind %q, not a service policy", pol.Name, pol.SourceKind)
	}
	spec, err := dbackup.ParseSourceSpec(pol.SourceKind, pol.SourceSpecJSON)
	if err != nil {
		return port.ServiceBackupResult{}, err
	}
	if spec.ServiceName != req.ServiceName {
		return port.ServiceBackupResult{}, fault.New(fault.Invalid, "policy %q targets service %q, not %q", pol.Name, spec.ServiceName, req.ServiceName)
	}
	if pol.SourceKind == dbackup.SourceServiceDocker && len(req.Mounts) > 0 {
		spec.Mounts = req.Mounts
	}

	router := ExecutionRouter[resolvedServiceBackup, port.ServiceBackupResult]{
		useLocal: func(in resolvedServiceBackup) bool {
			return m.HostStream != nil && (in.policy.NodeID == nil || m.isLocalNode(*in.policy.NodeID))
		},
		local:  localServiceBackupDriver{m: m},
		remote: spokeServiceBackupDriver{m: m},
	}
	return router.Route(ctx, resolvedServiceBackup{
		policy:         pol,
		target:         tg,
		installationID: instID,
		spec:           spec,
	})
}

type resolvedServiceRestore struct {
	req    port.ServiceRestoreRequest
	snap   dbackup.Snapshot
	policy dbackup.Policy
	target dbackup.Target
}

type localServiceRestoreDriver struct{ m *Module }

func (d localServiceRestoreDriver) Execute(ctx context.Context, in resolvedServiceRestore) (port.ServiceRestoreResult, error) {
	m := d.m
	req, snap, pol, tg := in.req, in.snap, in.policy, in.target
	if m.HostStream == nil {
		return port.ServiceRestoreResult{}, fault.New(fault.Internal, "host backup streamer is not configured")
	}
	if len(tg.TargetKeySealed) == 0 {
		return port.ServiceRestoreResult{}, fault.New(fault.Conflict, "backup target %q has no target_key_sealed", tg.Name)
	}
	targetKey, err := m.Sealer.Open(port.Binding{Table: "backup_targets", Row: tg.ID, Purpose: "backup-target-key"}, tg.TargetKeySealed)
	if err != nil {
		return port.ServiceRestoreResult{}, fmt.Errorf("open target_key_sealed: %w", err)
	}
	defer clear(targetKey)

	cap, err := m.authorizeHubTarget(tg, scopeHubSelf{})
	if err != nil {
		return port.ServiceRestoreResult{}, err
	}
	bs, err := m.openTargetStore(ctx, cap)
	if err != nil {
		return port.ServiceRestoreResult{}, err
	}
	rc, _, err := bs.GetStream(ctx, snap.ObjectKey)
	if err != nil {
		return port.ServiceRestoreResult{}, err
	}
	defer rc.Close()

	tmpDir, err := m.hubTempDir()
	if err != nil {
		return port.ServiceRestoreResult{}, err
	}
	// Decrypt + AEAD-verify into a restricted temp file BEFORE touching live data.
	plainPath, err := m.Codec.DecodeServiceToTempFile(rc, targetKey, tmpDir)
	if err != nil {
		return port.ServiceRestoreResult{}, fault.New(fault.SafetyCheck, "acbk decrypt failed: %v", err)
	}
	defer os.Remove(plainPath)

	pf, err := os.Open(plainPath)
	if err != nil {
		return port.ServiceRestoreResult{}, err
	}
	defer pf.Close()

	newID, restoreErr := m.HostStream.StreamRestore(ctx, port.HostRestoreStreamRequest{
		SourceKind:  string(pol.SourceKind),
		ServiceName: req.ServiceName,
		Mounts:      req.Mounts,
		CreateJSON:  req.CreateJSON,
	}, pf)
	if restoreErr != nil {
		return port.ServiceRestoreResult{}, restoreErr
	}
	return port.ServiceRestoreResult{
		SnapshotID:     snap.ID,
		NewContainerID: newID,
	}, nil
}

type spokeServiceRestoreDriver struct{ m *Module }

func (d spokeServiceRestoreDriver) Execute(ctx context.Context, in resolvedServiceRestore) (port.ServiceRestoreResult, error) {
	m := d.m
	req, snap := in.req, in.snap
	restoreID, doneCh, err := m.StartSpokeRestore(ctx, req.SnapshotID, req.ServiceName, req.Mounts, nil, req.CreateJSON)
	if err != nil {
		return port.ServiceRestoreResult{}, err
	}
	select {
	case err := <-doneCh:
		if err != nil {
			return port.ServiceRestoreResult{}, err
		}
		return port.ServiceRestoreResult{SnapshotID: snap.ID}, nil
	case <-ctx.Done():
		if e, ok := takeTypedWork[restoreWork](&m.spokes, restoreID); ok {
			e.cancelWork()
			e.finish(ctx.Err())
		}
		return port.ServiceRestoreResult{}, ctx.Err()
	}
}

// RunServiceRestore implements port.ServiceBackupRunner: downloads and decrypts
// an ACBK snapshot (rejecting raw .tar.gz or tampered ciphertext) and streams
// plaintext tar to the host (local) or dispatches WorkBackupRestore to a Spoke.
func (m *Module) RunServiceRestore(ctx context.Context, req port.ServiceRestoreRequest) (port.ServiceRestoreResult, error) {
	if req.SnapshotID == "" {
		return port.ServiceRestoreResult{}, fault.New(fault.Invalid, "snapshot_id is required for service.restore")
	}
	var snap dbackup.Snapshot
	var pol dbackup.Policy
	var tg dbackup.Target
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var ok bool
		var err error
		snap, ok, err = r.GetBackupSnapshot(req.SnapshotID)
		if err != nil {
			return err
		}
		if !ok || snap.DeletedAt != nil {
			return fault.New(fault.NotFound, "backup snapshot %q not found", req.SnapshotID)
		}
		pol, ok, err = r.GetBackupPolicy(snap.PolicyID)
		if err != nil || !ok {
			return fault.New(fault.NotFound, "backup policy %q not found", snap.PolicyID)
		}
		tg, ok, err = r.GetBackupTarget(snap.TargetID)
		if err != nil || !ok {
			return fault.New(fault.NotFound, "backup target %q not found", snap.TargetID)
		}
		return nil
	}); err != nil {
		return port.ServiceRestoreResult{}, err
	}
	if pol.SourceKind == dbackup.SourceHubControl {
		return port.ServiceRestoreResult{}, fault.New(fault.Invalid, "cannot restore hub_control snapshot via service.restore")
	}

	router := ExecutionRouter[resolvedServiceRestore, port.ServiceRestoreResult]{
		useLocal: func(in resolvedServiceRestore) bool {
			return in.policy.NodeID == nil || *in.policy.NodeID == "" || m.isLocalNode(*in.policy.NodeID)
		},
		local:  localServiceRestoreDriver{m: m},
		remote: spokeServiceRestoreDriver{m: m},
	}
	return router.Route(ctx, resolvedServiceRestore{
		req:    req,
		snap:   snap,
		policy: pol,
		target: tg,
	})
}

// hubTempDir returns the directory that gcLocalTempDir sweeps for stale Hub
// staging residuals. It uses the Hub snapshotter's temp dir when wired, otherwise
// Module.TempDir. Per the no-os-tempdir rule it never falls back to os.TempDir;
// a missing configuration is an internal error.
func (m *Module) hubTempDir() (string, error) {
	if m.Hub != nil {
		if dir := strings.TrimSpace(m.Hub.TempDir()); dir != "" {
			return dir, nil
		}
	}
	if dir := strings.TrimSpace(m.TempDir); dir != "" {
		return dir, nil
	}
	return "", fault.New(fault.Internal, "hub backup temp directory is not configured")
}
