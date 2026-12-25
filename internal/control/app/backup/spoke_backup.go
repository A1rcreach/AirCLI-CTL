package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
)

var (
	_ port.BackupNodeBridge    = (*Module)(nil)
	_ port.ServiceBackupRunner = (*Module)(nil)
)

// withRunScope links callerCtx cancellation into entryCtx for the duration of
// fn without leaking a watcher goroutine after fn returns.
func withRunScope(callerCtx, entryCtx context.Context, fn func(context.Context) error) error {
	runCtx := entryCtx
	if callerCtx != nil {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithCancel(entryCtx)
		stop := context.AfterFunc(callerCtx, cancel)
		defer func() {
			stop()
			cancel()
		}()
	}
	return fn(runCtx)
}

// pipeSide identifies which end of a pipeTransfer failed first.
type pipeSide int

const (
	pipeOK pipeSide = iota
	pipeProducerFailed
	pipeConsumerFailed
)

// pipeOutcome is the resolved result of a pipeTransfer. The causal failure is
// already attributed, so callers switch on Side instead of re-deriving which
// of the two raw errors is the root cause.
type pipeOutcome struct {
	Side pipeSide
	Err  error
}

// pipeTransfer brackets a streaming io.Pipe between a producer goroutine and
// a consumer on the current goroutine, ensuring bidirectional close and
// deterministic error attribution.
//
// Attribution rule: when the consumer fails first it closes the read end, so
// the producer observes io.ErrClosedPipe. That echo is not a producer failure;
// the consumer error is the root cause and is reported as pipeConsumerFailed.
// Otherwise any producer error is the root cause (the consumer then observes
// it through the pipe), and a consumer-only error is reported as such.
func pipeTransfer(
	ctx context.Context,
	produce func(context.Context, *io.PipeWriter) error,
	consume func(context.Context, *io.PipeReader) error,
) pipeOutcome {
	pr, pw := io.Pipe()
	prodCtx, cancelProd := context.WithCancel(ctx)
	defer cancelProd()
	prodErrCh := make(chan error, 1)
	go func() {
		err := produce(prodCtx, pw)
		_ = pw.CloseWithError(err)
		prodErrCh <- err
	}()
	consErr := consume(ctx, pr)
	_ = pr.Close()
	// Consumer failure closes the read end; cancel the producer sub-context so it
	// does not keep writing into a broken pipe until its own ctx expires.
	if consErr != nil {
		cancelProd()
	}
	prodErr := <-prodErrCh

	switch {
	case consErr != nil && (prodErr == nil || errors.Is(prodErr, io.ErrClosedPipe) || errors.Is(prodErr, context.Canceled)):
		return pipeOutcome{Side: pipeConsumerFailed, Err: consErr}
	case prodErr != nil:
		return pipeOutcome{Side: pipeProducerFailed, Err: prodErr}
	default:
		return pipeOutcome{Side: pipeOK}
	}
}

// TransferStrategy encapsulates transfer-mode-specific completion semantics
// for Spoke backup reports (Direct vs HubRelay).
type TransferStrategy interface {
	handleReport(ctx context.Context, m *Module, entry *workEntry[backupWork], rep port.BackupNodeReport) error
}

type directTransfer struct{}

func (directTransfer) handleReport(ctx context.Context, m *Module, entry *workEntry[backupWork], rep port.BackupNodeReport) error {
	switch rep.Phase {
	case "succeeded":
		return m.finalizeSpokeBackupSuccess(ctx, entry, rep.ManifestSHA256, rep.CiphertextSHA256, rep.CiphertextBytes)
	case "relay_ready":
		return fault.New(fault.Invalid, "relay_ready report not allowed for transfer_mode %q", entry.payload.target.TransferMode)
	default:
		return fault.New(fault.Invalid, "unknown backup report phase %q", rep.Phase)
	}
}

type hubRelayTransfer struct{}

func (hubRelayTransfer) handleReport(ctx context.Context, m *Module, entry *workEntry[backupWork], rep port.BackupNodeReport) error {
	switch rep.Phase {
	case "relay_ready":
		if m.Relay == nil {
			return fault.New(fault.Internal, "node stream relay not configured")
		}
		return m.completeHubRelayBackup(ctx, entry, rep)
	case "succeeded":
		return fault.New(fault.Invalid, "direct succeeded report not allowed for transfer_mode %q", entry.payload.target.TransferMode)
	default:
		return fault.New(fault.Invalid, "unknown backup report phase %q", rep.Phase)
	}
}

func transferStrategyFor(mode dbackup.TransferMode) TransferStrategy {
	if mode == dbackup.TransferHubRelay {
		return hubRelayTransfer{}
	}
	return directTransfer{}
}

func (m *Module) buildPutOptions(tg dbackup.Target) port.PutOptions {
	putOpts := port.PutOptions{CreateOnly: tg.ConditionalCreate == dbackup.ConditionalRequired}
	if lockCfg, err := dbackup.ParseRetentionLock(tg.RetentionLockJSON, tg.Kind); err == nil && lockCfg.Mode == "s3_object_lock" && lockCfg.Days > 0 {
		putOpts.Retention = &port.BlobRetention{
			Mode:        lockCfg.LockMode,
			RetainUntil: m.Clock.Now().UTC().Add(time.Duration(lockCfg.Days) * 24 * time.Hour),
		}
	}
	return putOpts
}

func checkCreateOnlyCapability(store port.BlobStore, opts port.PutOptions) error {
	if opts.CreateOnly && !store.Capabilities().AtomicCreateOnly {
		return fmt.Errorf("%w: target backend does not support atomic conditional create (set conditional_create=unsupported to allow best-effort writes)", port.ErrBlobPermanent)
	}
	return nil
}

// startSpokePolicyRunAsync inserts the run, registers inflight tracking, and
// returns the run together with its completion channel so callers never need a
// secondary getTypedWork lookup (eliminates the TOCTOU window between putWork
// and a later registry read).
func (m *Module) startSpokePolicyRunAsync(ctx context.Context, p dbackup.Policy, tg dbackup.Target, trigger dbackup.TriggerKind, scheduledFor *int64, sourceSpecOverride string) (dbackup.Run, <-chan error, error) {
	if p.NodeID == nil || *p.NodeID == "" {
		return dbackup.Run{}, nil, fault.New(fault.Invalid, "spoke policy %q missing node_id", p.Name)
	}
	if len(tg.TargetKeySealed) == 0 {
		return dbackup.Run{}, nil, fault.New(fault.Conflict, "target %q has no target_key_sealed", tg.Name)
	}
	nodeID := *p.NodeID
	if m.Relay != nil && !m.Relay.IsNodeOnline(nodeID) {
		return dbackup.Run{}, nil, fault.New(fault.ServiceFailed, "spoke node %q is offline", nodeID)
	}

	var instID string
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		instID, err = r.InstallationID()
		return err
	}); err != nil {
		return dbackup.Run{}, nil, err
	}

	prefix, err := dbackup.TargetPrefix(tg)
	if err != nil {
		return dbackup.Run{}, nil, err
	}

	now := m.Clock.Now().Unix()
	runID := m.IDs.New()
	snapshotID := m.IDs.New()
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

	if err := m.writeCleanup(func(r port.BackupRepo) error {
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

	renewDone := make(chan struct{})
	var closeRenewOnce sync.Once
	stopRenew := func() { closeRenewOnce.Do(func() { close(renewDone) }) }

	objKey, manKey, _ := dbackup.ObjectKeys(prefix, instID, p.ID, snapshotID, now)
	entry := &workEntry[backupWork]{
		id:        runID,
		nodeID:    nodeID,
		startedAt: m.Clock.Now(),
		ctx:       runCtx,
		cancel:    cancel,
		stopRenew: stopRenew,
		doneCh:    make(chan error, 1),
		payload: backupWork{
			snapshotID:         snapshotID,
			policy:             p,
			target:             tg,
			sourceSpecOverride: sourceSpecOverride,
			run:                run,
			objectKey:          objKey,
			manifestKey:        manKey,
			prevManifestSHA:    p.ChainHeadSHA256,
			installationID:     instID,
		},
	}

	m.spokes.putWork(runID, entry)

	// Lease renewal, hard-timeout, and cancellation monitor for this Spoke run.
	go func() {
		defer m.trackInflightEnd(runID)
		defer cancel()
		defer stopRenew()
		t := time.NewTicker(leaseRenewEvery)
		defer t.Stop()
		hard := time.NewTimer(spokeWorkHardTimeout)
		defer hard.Stop()
		for {
			select {
			case <-renewDone:
				return
			case <-runCtx.Done():
				m.cancelSpokeWorkEntry(runID)
				return
			case <-hard.C:
				m.failSpokeWorkTimeout(runID, "spoke_timeout", "spoke backup run exceeded hard timeout without completion")
				return
			case <-t.C:
				until := m.Clock.Now().Unix() + int64(leaseDuration.Seconds())
				_ = m.writeCleanup(func(r port.BackupRepo) error {
					_, err := r.RenewBackupLease(p.ID, leaseToken, until)
					return err
				})
			}
		}
	}()

	return run, entry.doneCh, nil
}

func (m *Module) cancelSpokeWorkEntry(runID string) {
	entry, ok := m.spokes.takeWork(runID)
	if !ok {
		return
	}
	if be, ok := entry.(*workEntry[backupWork]); ok {
		fin := m.Clock.Now().Unix()
		_ = m.writeCleanup(func(r port.BackupRepo) error {
			_, _ = r.TransitionBackupRun(be.payload.run.ID, be.payload.run.LeaseToken, dbackup.EventCancel, runPatch(nil, &fin, 0, "cancelled", "backup run cancelled"))
			return r.ReleaseBackupLease(be.payload.policy.ID, be.payload.run.LeaseToken)
		})
	}
	entry.finish(context.Canceled)
}

// failSpokeWorkTimeout marks a silent Spoke run as failed, releases its lease, and finishes waiters.
func (m *Module) failSpokeWorkTimeout(runID, code, detail string) {
	entry, ok := m.spokes.takeWork(runID)
	if !ok {
		return
	}
	if be, ok := entry.(*workEntry[backupWork]); ok {
		fin := m.Clock.Now().Unix()
		consecutive := 0
		_ = m.writeCleanup(func(r port.BackupRepo) error {
			_, _ = r.TransitionBackupRun(be.payload.run.ID, be.payload.run.LeaseToken, dbackup.EventFail, runPatch(nil, &fin, 0, code, detail))
			if cur, ok, err := r.GetBackupPolicy(be.payload.policy.ID); err == nil && ok {
				consecutive = cur.ConsecutiveFailures + 1
				_ = r.UpdateBackupPolicyAfterRun(cur.ID, fin, cur.NextRunAt, consecutive, cur.ChainHeadSHA256, fin)
			}
			return r.ReleaseBackupLease(be.payload.policy.ID, be.payload.run.LeaseToken)
		})
		cctx, cancel := cleanupContext(dbCommitTimeout)
		defer cancel()
		m.emitRunFailed(cctx, be.payload.policy, be.payload.target, consecutive, code, detail)
		m.recordAudit(cctx, "backup-spoke", "system", "backup.run.finish", be.payload.run.ID, "failed", code,
			formatAuditDetail("policy=%s node=%s err=%s", be.payload.policy.Name, be.nodeID, detail))
	}
	entry.finish(fault.New(fault.ServiceFailed, "%s: %s", code, detail))
}

// ResetSpokeDispatch implements port.BackupNodeBridge: after a session rebuild,
// unfinished work that was listed but never granted can be offered again.
func (m *Module) ResetSpokeDispatch(nodeID string) {
	m.spokes.resetDispatch(nodeID)
}

// PendingBackupWork returns active backup/restore work items awaiting dispatch to nodeID.
func (m *Module) PendingBackupWork(_ context.Context, nodeID string) ([]port.BackupWorkItem, error) {
	m.spokes.mu.Lock()
	defer m.spokes.mu.Unlock()
	var out []port.BackupWorkItem
	for _, w := range m.spokes.work {
		if w.workNodeID() != nodeID || w.isDispatched() || w.workCtx().Err() != nil {
			continue
		}
		switch e := w.(type) {
		case *workEntry[backupWork]:
			specJSON := e.payload.policy.SourceSpecJSON
			if e.payload.sourceSpecOverride != "" {
				specJSON = e.payload.sourceSpecOverride
			}
			meta, err := json.Marshal(dn.BackupRunWorkMeta{
				RunID:        e.id,
				SnapshotID:   e.payload.snapshotID,
				PolicyID:     e.payload.policy.ID,
				SourceKind:   string(e.payload.policy.SourceKind),
				SourceSpec:   specJSON,
				TransferMode: string(e.payload.target.TransferMode),
			})
			if err != nil {
				continue
			}
			e.dispatched = true
			out = append(out, port.BackupWorkItem{
				ID:       e.id + ":backup.run:" + nodeID,
				Kind:     string(dn.WorkBackupRun),
				JobID:    e.id,
				MetaJSON: string(meta),
			})
		case *workEntry[restoreWork]:
			meta, err := json.Marshal(dn.BackupRestoreWorkMeta{
				RestoreID:    e.id,
				SnapshotID:   e.payload.snapshotID,
				ServiceName:  e.payload.serviceName,
				SourceKind:   string(e.payload.policy.SourceKind),
				Mounts:       e.payload.mounts,
				Remaps:       e.payload.remaps,
				TransferMode: string(e.payload.target.TransferMode),
				RelayToken:   e.payload.relayToken,
				CreateJSON:   string(e.payload.createJSON),
			})
			if err != nil {
				continue
			}
			e.dispatched = true
			out = append(out, port.BackupWorkItem{
				ID:       e.id + ":backup.restore:" + nodeID,
				Kind:     string(dn.WorkBackupRestore),
				JobID:    e.id,
				MetaJSON: string(meta),
			})
		}
	}
	return out, nil
}

// HandleBackupGrant validates that runID belongs to nodeID and is active, then
// returns run-scoped credentials. For transfer_mode == "hub_relay", external
// target credentials are NEVER opened or returned.
func (m *Module) HandleBackupGrant(ctx context.Context, nodeID, runID, kind string) (port.BackupGrant, error) {
	w, ok := m.spokes.getWork(runID)
	if !ok {
		return port.BackupGrant{}, fault.New(fault.NotFound, "backup work %q not active", runID)
	}
	if w.workNodeID() != nodeID {
		return port.BackupGrant{}, fault.New(fault.Denied, "backup work %q does not belong to node %q", runID, nodeID)
	}
	if string(w.workKind()) != kind {
		return port.BackupGrant{}, fault.New(fault.Invalid, "backup work %q kind mismatch", runID)
	}
	if w.workCtx().Err() != nil {
		return port.BackupGrant{}, fault.New(fault.Conflict, "backup work %q has been cancelled", runID)
	}

	var (
		tg    dbackup.Target
		grant port.BackupGrant
	)
	switch e := w.(type) {
	case *workEntry[backupWork]:
		tg = e.payload.target
		specJSON := e.payload.policy.SourceSpecJSON
		if e.payload.sourceSpecOverride != "" {
			specJSON = e.payload.sourceSpecOverride
		}
		grant = port.BackupGrant{
			RunID:              e.id,
			SnapshotID:         e.payload.snapshotID,
			PolicyID:           e.payload.policy.ID,
			SourceKind:         string(e.payload.policy.SourceKind),
			SourceSpecJSON:     specJSON,
			TransferMode:       string(tg.TransferMode),
			InstallationID:     e.payload.installationID,
			ObjectKey:          e.payload.objectKey,
			ManifestKey:        e.payload.manifestKey,
			PrevManifestSHA256: e.payload.prevManifestSHA,
		}
	case *workEntry[restoreWork]:
		tg = e.payload.target
		grant = port.BackupGrant{
			RunID:            e.id,
			SnapshotID:       e.payload.snapshotID,
			PolicyID:         e.payload.policy.ID,
			SourceKind:       string(e.payload.policy.SourceKind),
			SourceSpecJSON:   e.payload.policy.SourceSpecJSON,
			TransferMode:     string(tg.TransferMode),
			InstallationID:   e.payload.installationID,
			ObjectKey:        e.payload.objectKey,
			CiphertextSHA256: e.payload.ciphertextSHA,
		}
	}

	// Open target_key_sealed outside any SQLite write transaction.
	targetKey, err := m.Sealer.Open(port.Binding{Table: "backup_targets", Row: tg.ID, Purpose: "backup-target-key"}, tg.TargetKeySealed)
	if err != nil {
		return port.BackupGrant{}, fmt.Errorf("open target_key_sealed: %w", err)
	}
	grant.TargetKey = targetKey

	// Strictly enforce transfer_mode credential boundary:
	// - direct: Spoke receives target config + scoped secret (cleared by caller)
	// - hub_relay: Spoke NEVER receives external target credentials or config
	if tg.TransferMode == dbackup.TransferDirect {
		grant.TargetKind = string(tg.Kind)
		grant.TargetConfigJSON = tg.ConfigJSON
		grant.TargetNetworkScope = string(tg.NetworkScope)
		grant.TargetConditionalCreate = string(tg.ConditionalCreate)
		grant.TargetRetentionLockJSON = tg.RetentionLockJSON
		if len(tg.SecretSealed) > 0 {
			sec, err := m.Sealer.Open(port.Binding{Table: "backup_targets", Row: tg.ID, Purpose: "backup-target-secret"}, tg.SecretSealed)
			if err != nil {
				clear(targetKey)
				return port.BackupGrant{}, fmt.Errorf("open target secret_sealed: %w", err)
			}
			grant.TargetSecret = sec
		}
	}

	grantCount, regrant := m.spokes.markGranted(w)
	if regrant {
		slog.Warn("backup grant re-issued",
			"run_id", w.workID(),
			"node_id", nodeID,
			"kind", kind,
			"grant_count", grantCount,
		)
	}

	if be, ok := w.(*workEntry[backupWork]); ok {
		startUnix := m.Clock.Now().Unix()
		if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
			_, err := r.TransitionBackupRun(be.payload.run.ID, be.payload.run.LeaseToken, dbackup.EventStart, runPatch(&startUnix, nil, 0, "", ""))
			return err
		}); err != nil {
			clear(targetKey)
			clear(grant.TargetSecret)
			return port.BackupGrant{}, fmt.Errorf("update backup run state: %w", err)
		}
	}
	return grant, nil
}

// HandleBackupReport processes phase transitions and completion reports from a
// Spoke via node.session.backup.report.
func (m *Module) HandleBackupReport(ctx context.Context, nodeID string, rep port.BackupNodeReport) error {
	w, ok := m.spokes.getWork(rep.RunID)
	if !ok {
		return fault.New(fault.NotFound, "backup work %q not active", rep.RunID)
	}
	if w.workNodeID() != nodeID {
		return fault.New(fault.Denied, "backup work %q does not belong to node %q", rep.RunID, nodeID)
	}

	switch e := w.(type) {
	case *workEntry[restoreWork]:
		return m.handleSpokeRestoreReport(e, rep)
	case *workEntry[backupWork]:
		switch rep.Phase {
		case "running":
			until := m.Clock.Now().Unix() + int64(leaseDuration.Seconds())
			return m.Store.Write(ctx, func(r port.BackupRepo) error {
				_, err := r.RenewBackupLease(e.payload.policy.ID, e.payload.run.LeaseToken, until)
				return err
			})
		case "failed", "cancelled":
			return m.finalizeSpokeBackupFailure(ctx, e, rep.Phase, rep.ErrorCode, rep.ErrorDetail)
		default:
			return transferStrategyFor(e.payload.target.TransferMode).handleReport(ctx, m, e, rep)
		}
	default:
		return fault.New(fault.Internal, "unknown spoke work type for %q", rep.RunID)
	}
}

func (m *Module) completeHubRelayBackup(ctx context.Context, entry *workEntry[backupWork], rep port.BackupNodeReport) error {
	failWith := func(phase, code string, err error) error {
		cctx, cancel := cleanupContext(dbCommitTimeout)
		defer cancel()
		_ = m.finalizeSpokeBackupFailure(cctx, entry, phase, code, err.Error())
		return err
	}
	phaseFor := func(err error) string {
		if errors.Is(err, context.Canceled) {
			return "cancelled"
		}
		return "failed"
	}

	return withRunScope(ctx, entry.ctx, func(runCtx context.Context) error {
		cap, err := m.authorizeHubTarget(entry.payload.target, scopeHubRelay{})
		if err != nil {
			return failWith("failed", "target_open_failed", err)
		}
		bs, err := m.openTargetStore(runCtx, cap)
		if err != nil {
			return failWith("failed", "target_open_failed", err)
		}

		putOpts := m.buildPutOptions(entry.payload.target)
		if err := checkCreateOnlyCapability(bs, putOpts); err != nil {
			return failWith("failed", "upload_failed", err)
		}
		var (
			pulledBytes int64
			pulledSHA   string
			meta        port.ObjectMeta
		)
		outcome := pipeTransfer(
			runCtx,
			func(pctx context.Context, pw *io.PipeWriter) error {
				n, sha, perr := m.Relay.PullBackupBlob(pctx, entry.nodeID, entry.id, rep.RelayToken, rep.CiphertextSHA256, pw)
				pulledBytes = n
				pulledSHA = sha
				return perr
			},
			func(cctx context.Context, pr *io.PipeReader) error {
				var err error
				meta, err = bs.PutStream(cctx, entry.payload.objectKey, pr, putOpts)
				return err
			},
		)
		switch outcome.Side {
		case pipeProducerFailed:
			return failWith(phaseFor(outcome.Err), "relay_pull_failed", outcome.Err)
		case pipeConsumerFailed:
			return failWith(phaseFor(outcome.Err), "upload_failed", outcome.Err)
		}

		cipherBytes := meta.Size
		if cipherBytes == 0 {
			cipherBytes = pulledBytes
		}
		if cipherBytes == 0 {
			cipherBytes = rep.CiphertextBytes
		}
		cipherSHA := pulledSHA
		if cipherSHA == "" {
			cipherSHA = rep.CiphertextSHA256
		}

		manifest := port.ACBKManifest{
			SnapshotID:         entry.payload.snapshotID,
			PolicyID:           entry.payload.policy.ID,
			ObjectKey:          entry.payload.objectKey,
			HeaderSHA256:       rep.HeaderSHA256,
			PayloadSHA256:      rep.PayloadSHA256,
			CiphertextSHA256:   cipherSHA,
			CiphertextBytes:    cipherBytes,
			CreatedAt:          m.Clock.Now().Unix(),
			PrevManifestSHA256: entry.payload.prevManifestSHA,
		}
		manifestBytes, manifestSHA, err := m.Codec.MarshalManifest(manifest)
		if err != nil {
			_ = m.deleteBlobBounded(bs, entry.payload.objectKey)
			return failWith("failed", "manifest_marshal_failed", err)
		}
		if _, err := bs.PutStream(runCtx, entry.payload.manifestKey, bytes.NewReader(manifestBytes), putOpts); err != nil {
			_ = m.deleteBlobBounded(bs, entry.payload.objectKey)
			return failWith("failed", "manifest_upload_failed", err)
		}
		return m.finalizeSpokeBackupSuccess(ctx, entry, manifestSHA, cipherSHA, cipherBytes)
	})
}

func (m *Module) finalizeSpokeBackupSuccess(ctx context.Context, entry *workEntry[backupWork], manifestSHA, cipherSHA string, cipherBytes int64) error {
	m.spokes.deleteWork(entry.id)

	fin := m.Clock.Now().Unix()
	snap := dbackup.Snapshot{
		ID:                 entry.payload.snapshotID,
		PolicyID:           entry.payload.policy.ID,
		TargetID:           entry.payload.target.ID,
		RunID:              entry.payload.run.ID,
		ObjectKey:          entry.payload.objectKey,
		ManifestKey:        entry.payload.manifestKey,
		ManifestSHA256:     manifestSHA,
		PrevManifestSHA256: entry.payload.prevManifestSHA,
		CiphertextSHA256:   cipherSHA,
		CiphertextBytes:    cipherBytes,
		EnvelopeKind:       dbackup.EnvelopeTargetKey,
		RecoveryKeyFP:      nil,
		VerifyState:        dbackup.VerifyUnverified,
		CreatedAt:          fin,
	}
	if snap.PrevManifestSHA256 == "" {
		snap.PrevManifestSHA256 = hashchain.Genesis
	}

	err := m.writeCleanup(func(r port.BackupRepo) error {
		updated, err := r.TransitionBackupRun(entry.payload.run.ID, entry.payload.run.LeaseToken, dbackup.EventSucceed, runPatch(nil, &fin, cipherBytes, "", ""))
		if err != nil {
			return err
		}
		if !updated {
			return fault.New(fault.Conflict, "backup lease lost for run %q", entry.payload.run.ID)
		}
		if err := r.InsertBackupSnapshot(snap); err != nil {
			return err
		}
		if cur, found, err := r.GetBackupPolicy(entry.payload.policy.ID); err != nil {
			return err
		} else if found {
			return r.UpdateBackupPolicyAfterRun(entry.payload.policy.ID, fin, cur.NextRunAt, 0, manifestSHA, fin)
		}
		return nil
	})
	if err == nil {
		m.resolveRunAlerts(ctx, entry.payload.policy.ID, entry.payload.target.ID)
		m.recordAudit(ctx, "backup-spoke", "system", "backup.run.finish", entry.payload.run.ID, "ok", "",
			formatAuditDetail("policy=%s node=%s snapshot=%s bytes=%d", entry.payload.policy.Name, entry.nodeID, snap.ID, cipherBytes))
		if m.Blobs != nil {
			prefix, perr := dbackup.TargetPrefix(entry.payload.target)
			if perr != nil {
				slog.Warn("backup spoke retention skipped: target prefix failed",
					"event", "retention_prefix_failed",
					"policy_id", entry.payload.policy.ID,
					"target_id", entry.payload.target.ID,
					"error", redact.Line(perr.Error()),
				)
				m.recordAudit(ctx, "backup-retention", "system", "backup.retention.prepare", entry.payload.policy.ID, "error", "retention_prefix_failed",
					formatAuditDetail("target=%s err=%v", entry.payload.target.ID, perr))
			} else if cap, cerr := m.authorizeHubTarget(entry.payload.target, scopePolicy{pol: entry.payload.policy}); cerr == nil {
				store, serr := m.openTargetStore(ctx, cap)
				if serr != nil {
					slog.Warn("backup spoke retention skipped: open target store failed",
						"event", "retention_open_failed",
						"policy_id", entry.payload.policy.ID,
						"target_id", entry.payload.target.ID,
						"error", redact.Line(serr.Error()),
					)
					m.recordAudit(ctx, "backup-retention", "system", "backup.retention.prepare", entry.payload.policy.ID, "error", "retention_open_failed",
						formatAuditDetail("target=%s err=%v", entry.payload.target.ID, serr))
				} else {
					m.applyRetention(ctx, entry.payload.policy, entry.payload.target, store, prefix, entry.payload.installationID)
				}
			} else if !errors.Is(cerr, ErrSpokeLocalTarget) {
				slog.Warn("backup spoke retention skipped: target access denied",
					"event", "retention_open_failed",
					"policy_id", entry.payload.policy.ID,
					"target_id", entry.payload.target.ID,
					"error", redact.Line(cerr.Error()),
				)
				m.recordAudit(ctx, "backup-retention", "system", "backup.retention.prepare", entry.payload.policy.ID, "error", "retention_open_failed",
					formatAuditDetail("target=%s err=%v", entry.payload.target.ID, cerr))
			}
		}
		_ = m.writeCleanup(func(r port.BackupRepo) error {
			return r.ReleaseBackupLease(entry.payload.policy.ID, entry.payload.run.LeaseToken)
		})
	} else {
		m.abandonSpokeBackupCommit(entry, err)
	}
	entry.finish(err)
	return err
}

// abandonSpokeBackupCommit converges a Spoke run whose success commit failed:
// unless the lease was lost (another owner now controls the run), the run is
// marked failed and its lease released; objects this hub_relay run uploaded are
// removed best-effort when they were not recorded as a snapshot.
func (m *Module) abandonSpokeBackupCommit(entry *workEntry[backupWork], cause error) {
	leaseLost := errors.Is(cause, fault.Conflict)
	if !leaseLost {
		fin := m.Clock.Now().Unix()
		detail := redact.Line(cause.Error())
		consecutive := 0
		if werr := m.writeCleanup(func(r port.BackupRepo) error {
			_, _ = r.TransitionBackupRun(entry.payload.run.ID, entry.payload.run.LeaseToken, dbackup.EventFail, runPatch(nil, &fin, 0, "commit_failed", detail))
			if cur, ok, err := r.GetBackupPolicy(entry.payload.policy.ID); err == nil && ok {
				consecutive = cur.ConsecutiveFailures + 1
				_ = r.UpdateBackupPolicyAfterRun(cur.ID, fin, cur.NextRunAt, consecutive, cur.ChainHeadSHA256, fin)
			}
			return r.ReleaseBackupLease(entry.payload.policy.ID, entry.payload.run.LeaseToken)
		}); werr != nil {
			slog.Warn("backup spoke commit-failure convergence write failed",
				"event", "commit_failure_converge_failed",
				"run_id", entry.payload.run.ID,
				"error", redact.Line(werr.Error()),
			)
		}
		cctx, cancel := cleanupContext(dbCommitTimeout)
		defer cancel()
		m.emitRunFailed(cctx, entry.payload.policy, entry.payload.target, consecutive, "commit_failed", detail)
	}
	actx, acancel := cleanupContext(dbCommitTimeout)
	defer acancel()
	m.recordAudit(actx, "backup-spoke", "system", "backup.run.finish", entry.payload.run.ID, "error", "commit_failed",
		formatAuditDetail("policy=%s node=%s lease_lost=%t err=%v", entry.payload.policy.Name, entry.nodeID, leaseLost, cause))

	if entry.payload.target.TransferMode != dbackup.TransferHubRelay || m.Blobs == nil {
		return
	}
	recorded := map[string]bool{}
	if rerr := m.readCleanup(func(r port.BackupRepo) error {
		snaps, err := r.ListBackupSnapshots(entry.payload.policy.ID, true)
		if err != nil {
			return err
		}
		for _, s := range snaps {
			recorded[s.ObjectKey] = true
			recorded[s.ManifestKey] = true
			if s.TombstoneKey != nil {
				recorded[*s.TombstoneKey] = true
			}
		}
		return nil
	}); rerr != nil {
		slog.Warn("backup spoke commit-failure rollback skipped: cannot confirm objects are unrecorded",
			"event", "commit_rollback_skipped",
			"run_id", entry.payload.run.ID,
			"error", redact.Line(rerr.Error()),
		)
		return
	}
	cap, cerr := m.authorizeHubTarget(entry.payload.target, scopeHubRelay{})
	if cerr != nil {
		slog.Warn("backup spoke commit-failure rollback skipped: target access denied",
			"event", "commit_rollback_open_failed",
			"run_id", entry.payload.run.ID,
			"target_id", entry.payload.target.ID,
			"error", redact.Line(cerr.Error()),
		)
		return
	}
	bctx, bcancel := cleanupContext(blobCleanupTimeout)
	defer bcancel()
	store, oerr := m.openTargetStore(bctx, cap)
	if oerr != nil {
		slog.Warn("backup spoke commit-failure rollback skipped: open target store failed",
			"event", "commit_rollback_open_failed",
			"run_id", entry.payload.run.ID,
			"target_id", entry.payload.target.ID,
			"error", redact.Line(oerr.Error()),
		)
		return
	}
	for _, key := range []string{entry.payload.manifestKey, entry.payload.objectKey} {
		if key == "" || recorded[key] {
			continue
		}
		if derr := m.deleteBlobBounded(store, key); derr != nil {
			slog.Warn("backup spoke commit-failure rollback delete failed",
				"event", "commit_rollback_delete_failed",
				"run_id", entry.payload.run.ID,
				"key", key,
				"error", redact.Line(derr.Error()),
			)
		}
	}
}

func (m *Module) finalizeSpokeBackupFailure(ctx context.Context, entry *workEntry[backupWork], phase, errCode, errDetail string) error {
	m.spokes.deleteWork(entry.id)

	fin := m.Clock.Now().Unix()
	st := dbackup.RunFailed
	ev := dbackup.EventFail
	if phase == "cancelled" {
		st = dbackup.RunCancelled
		ev = dbackup.EventCancel
		if errCode == "" {
			errCode = "cancelled"
		}
	}
	consecutive := 0
	_ = m.writeCleanup(func(r port.BackupRepo) error {
		_, _ = r.TransitionBackupRun(entry.payload.run.ID, entry.payload.run.LeaseToken, ev, runPatch(nil, &fin, 0, errCode, errDetail))
		if st == dbackup.RunFailed {
			if cur, ok, err := r.GetBackupPolicy(entry.payload.policy.ID); err == nil && ok {
				consecutive = cur.ConsecutiveFailures + 1
				_ = r.UpdateBackupPolicyAfterRun(cur.ID, fin, cur.NextRunAt, consecutive, cur.ChainHeadSHA256, fin)
			}
		}
		return r.ReleaseBackupLease(entry.payload.policy.ID, entry.payload.run.LeaseToken)
	})
	if st == dbackup.RunFailed {
		m.emitRunFailed(ctx, entry.payload.policy, entry.payload.target, consecutive, errCode, errDetail)
	}
	m.recordAudit(ctx, "backup-spoke", "system", "backup.run.finish", entry.payload.run.ID, string(st), errCode,
		formatAuditDetail("policy=%s node=%s err=%s", entry.payload.policy.Name, entry.nodeID, errDetail))
	entry.finish(fault.New(fault.Internal, "%s: %s", errCode, errDetail))
	return nil
}
