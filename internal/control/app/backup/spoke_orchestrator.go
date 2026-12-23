package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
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

// spokeRegistry owns active Spoke work entries and per-run cancel functions.
// Never acquired while holding schedulerState.mu or pendingKeyStore.mu.
type spokeRegistry struct {
	mu         sync.Mutex
	work       map[string]*spokeWorkEntry
	runCancels map[string]context.CancelFunc
	// stopped is set by cancelAll (Module.Stop) and cleared by markRunning
	// (Module.Start). Guarded by mu.
	stopped bool
}

// markRunning reopens the registry for a new Module.Start lifecycle.
func (r *spokeRegistry) markRunning() {
	r.mu.Lock()
	r.stopped = false
	r.mu.Unlock()
}

// registerCancel records the cancel function of an inflight run. If the
// registry has been stopped (Module.Stop), the cancel is invoked immediately
// and never stored, so a run that passed beginInflight just before Stop can
// never escape cancellation and wedge waitInflight.
func (r *spokeRegistry) registerCancel(runID string, cancel context.CancelFunc) {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		return
	}
	if r.runCancels == nil {
		r.runCancels = map[string]context.CancelFunc{}
	}
	r.runCancels[runID] = cancel
	r.mu.Unlock()
}

func (r *spokeRegistry) deleteCancel(runID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.runCancels, runID)
}

func (r *spokeRegistry) cancelRun(runID string) {
	r.mu.Lock()
	cancel := r.runCancels[runID]
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// cancelAll marks the registry stopped and cancels every registered run.
// Later registerCancel calls cancel immediately until markRunning.
func (r *spokeRegistry) cancelAll() {
	r.mu.Lock()
	r.stopped = true
	cancels := make([]context.CancelFunc, 0, len(r.runCancels))
	for _, rc := range r.runCancels {
		cancels = append(cancels, rc)
	}
	r.runCancels = nil
	r.mu.Unlock()
	for _, rc := range cancels {
		rc()
	}
}

func (r *spokeRegistry) putWork(id string, e *spokeWorkEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.work == nil {
		r.work = map[string]*spokeWorkEntry{}
	}
	r.work[id] = e
}

func (r *spokeRegistry) getWork(id string) (*spokeWorkEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.work[id]
	return e, ok
}

func (r *spokeRegistry) takeWork(id string) (*spokeWorkEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.work[id]
	if ok {
		delete(r.work, id)
	}
	return e, ok
}

func (r *spokeRegistry) takeWorkIfKind(id string, kind dn.WorkKind) (*spokeWorkEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.work[id]
	if ok && e.kind == kind {
		delete(r.work, id)
		return e, true
	}
	return nil, false
}

func (r *spokeRegistry) deleteWork(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.work, id)
}

func (r *spokeRegistry) resetDispatch(nodeID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.work {
		if e.nodeID == nodeID && !e.granted {
			e.dispatched = false
		}
	}
}

func (r *spokeRegistry) markGranted(e *spokeWorkEntry) (int, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e.grantCount++
	e.granted = true
	return e.grantCount, e.grantCount > 1
}

type spokeWorkEntry struct {
	id                 string // runID or restoreID
	kind               dn.WorkKind
	nodeID             string
	snapshotID         string
	policy             dbackup.Policy
	target             dbackup.Target
	sourceSpecOverride string
	run                dbackup.Run
	objectKey          string
	manifestKey        string
	prevManifestSHA    string
	ciphertextSHA      string
	installationID     string
	mounts             []string
	remaps             []dn.RestoreRemap
	serviceName        string
	createJSON         []byte
	relayToken         string // hub_relay restore staging token (≠ id)
	dispatched         bool
	granted            bool
	grantCount         int
	startedAt          time.Time
	ctx                context.Context
	cancel             context.CancelFunc
	stopRenew          func()
	doneCh             chan error
	finishOnce         sync.Once
}

func (e *spokeWorkEntry) finish(err error) {
	e.finishOnce.Do(func() {
		if e.stopRenew != nil {
			e.stopRenew()
		}
		if e.doneCh != nil {
			e.doneCh <- err
			close(e.doneCh)
		}
	})
}

func (m *Module) startSpokePolicyRunAsync(ctx context.Context, p dbackup.Policy, tg dbackup.Target, trigger dbackup.TriggerKind, scheduledFor *int64, sourceSpecOverride string) (dbackup.Run, error) {
	if p.NodeID == nil || *p.NodeID == "" {
		return dbackup.Run{}, fault.New(fault.Invalid, "spoke policy %q missing node_id", p.Name)
	}
	if len(tg.TargetKeySealed) == 0 {
		return dbackup.Run{}, fault.New(fault.Conflict, "target %q has no target_key_sealed", tg.Name)
	}
	nodeID := *p.NodeID
	if m.Relay != nil && !m.Relay.IsNodeOnline(nodeID) {
		return dbackup.Run{}, fault.New(fault.ServiceFailed, "spoke node %q is offline", nodeID)
	}

	var instID string
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		instID, err = r.InstallationID()
		return err
	}); err != nil {
		return dbackup.Run{}, err
	}

	prefix, err := dbackup.TargetPrefix(tg)
	if err != nil {
		return dbackup.Run{}, err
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

	renewDone := make(chan struct{})
	var closeRenewOnce sync.Once
	stopRenew := func() { closeRenewOnce.Do(func() { close(renewDone) }) }

	entry := &spokeWorkEntry{
		id:                 runID,
		kind:               dn.WorkBackupRun,
		nodeID:             nodeID,
		snapshotID:         snapshotID,
		policy:             p,
		target:             tg,
		sourceSpecOverride: sourceSpecOverride,
		run:                run,
		objectKey:          func() string { k, _, _ := dbackup.ObjectKeys(prefix, instID, p.ID, snapshotID, now); return k }(),
		manifestKey:        func() string { _, k, _ := dbackup.ObjectKeys(prefix, instID, p.ID, snapshotID, now); return k }(),
		prevManifestSHA:    p.ChainHeadSHA256,
		installationID:     instID,
		startedAt:          m.Clock.Now(),
		ctx:                runCtx,
		cancel:             cancel,
		stopRenew:          stopRenew,
		doneCh:             make(chan error, 1),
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

	return run, nil
}

func (m *Module) cancelSpokeWorkEntry(runID string) {
	entry, ok := m.spokes.takeWork(runID)
	if !ok {
		return
	}
	if entry.kind == dn.WorkBackupRun {
		fin := m.Clock.Now().Unix()
		_ = m.writeCleanup(func(r port.BackupRepo) error {
			_, _ = r.TransitionBackupRun(entry.run.ID, entry.run.LeaseToken, dbackup.EventCancel, runPatch(nil, &fin, 0, "cancelled", "backup run cancelled"))
			return r.ReleaseBackupLease(entry.policy.ID, entry.run.LeaseToken)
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
	if entry.kind == dn.WorkBackupRun {
		fin := m.Clock.Now().Unix()
		consecutive := 0
		_ = m.writeCleanup(func(r port.BackupRepo) error {
			_, _ = r.TransitionBackupRun(entry.run.ID, entry.run.LeaseToken, dbackup.EventFail, runPatch(nil, &fin, 0, code, detail))
			if cur, ok, err := r.GetBackupPolicy(entry.policy.ID); err == nil && ok {
				consecutive = cur.ConsecutiveFailures + 1
				_ = r.UpdateBackupPolicyAfterRun(cur.ID, fin, cur.NextRunAt, consecutive, cur.ChainHeadSHA256, fin)
			}
			return r.ReleaseBackupLease(entry.policy.ID, entry.run.LeaseToken)
		})
		cctx, cancel := cleanupContext(dbCommitTimeout)
		defer cancel()
		m.emitRunFailed(cctx, entry.policy, entry.target, consecutive, code, detail)
		m.recordAudit(cctx, "backup-spoke", "system", "backup.run.finish", entry.run.ID, "failed", code,
			formatAuditDetail("policy=%s node=%s err=%s", entry.policy.Name, entry.nodeID, detail))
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
	for _, e := range m.spokes.work {
		if e.nodeID != nodeID || e.dispatched || e.ctx.Err() != nil {
			continue
		}
		switch e.kind {
		case dn.WorkBackupRun:
			specJSON := e.policy.SourceSpecJSON
			if e.sourceSpecOverride != "" {
				specJSON = e.sourceSpecOverride
			}
			meta, err := json.Marshal(dn.BackupRunWorkMeta{
				RunID:        e.id,
				SnapshotID:   e.snapshotID,
				PolicyID:     e.policy.ID,
				SourceKind:   string(e.policy.SourceKind),
				SourceSpec:   specJSON,
				TransferMode: string(e.target.TransferMode),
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
		case dn.WorkBackupRestore:
			meta, err := json.Marshal(dn.BackupRestoreWorkMeta{
				RestoreID:    e.id,
				SnapshotID:   e.snapshotID,
				ServiceName:  e.serviceName,
				SourceKind:   string(e.policy.SourceKind),
				Mounts:       e.mounts,
				Remaps:       e.remaps,
				TransferMode: string(e.target.TransferMode),
				RelayToken:   e.relayToken,
				CreateJSON:   string(e.createJSON),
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
	entry, ok := m.spokes.getWork(runID)
	if !ok {
		return port.BackupGrant{}, fault.New(fault.NotFound, "backup work %q not active", runID)
	}
	if entry.nodeID != nodeID {
		return port.BackupGrant{}, fault.New(fault.Denied, "backup work %q does not belong to node %q", runID, nodeID)
	}
	if string(entry.kind) != kind {
		return port.BackupGrant{}, fault.New(fault.Invalid, "backup work %q kind mismatch", runID)
	}
	if entry.ctx.Err() != nil {
		return port.BackupGrant{}, fault.New(fault.Conflict, "backup work %q has been cancelled", runID)
	}

	// Open target_key_sealed outside any SQLite write transaction.
	targetKey, err := m.Sealer.Open(port.Binding{Table: "backup_targets", Row: entry.target.ID, Purpose: "backup-target-key"}, entry.target.TargetKeySealed)
	if err != nil {
		return port.BackupGrant{}, fmt.Errorf("open target_key_sealed: %w", err)
	}

	specJSON := entry.policy.SourceSpecJSON
	if entry.sourceSpecOverride != "" {
		specJSON = entry.sourceSpecOverride
	}

	grant := port.BackupGrant{
		RunID:              entry.id,
		SnapshotID:         entry.snapshotID,
		PolicyID:           entry.policy.ID,
		SourceKind:         string(entry.policy.SourceKind),
		SourceSpecJSON:     specJSON,
		TransferMode:       string(entry.target.TransferMode),
		InstallationID:     entry.installationID,
		ObjectKey:          entry.objectKey,
		ManifestKey:        entry.manifestKey,
		PrevManifestSHA256: entry.prevManifestSHA,
		CiphertextSHA256:   entry.ciphertextSHA,
		TargetKey:          targetKey,
	}

	// Strictly enforce transfer_mode credential boundary:
	// - direct: Spoke receives target config + scoped secret (cleared by caller)
	// - hub_relay: Spoke NEVER receives external target credentials or config
	if entry.target.TransferMode == dbackup.TransferDirect {
		grant.TargetKind = string(entry.target.Kind)
		grant.TargetConfigJSON = entry.target.ConfigJSON
		grant.TargetNetworkScope = string(entry.target.NetworkScope)
		grant.TargetConditionalCreate = string(entry.target.ConditionalCreate)
		grant.TargetRetentionLockJSON = entry.target.RetentionLockJSON
		if len(entry.target.SecretSealed) > 0 {
			sec, err := m.Sealer.Open(port.Binding{Table: "backup_targets", Row: entry.target.ID, Purpose: "backup-target-secret"}, entry.target.SecretSealed)
			if err != nil {
				clear(targetKey)
				return port.BackupGrant{}, fmt.Errorf("open target secret_sealed: %w", err)
			}
			grant.TargetSecret = sec
		}
	}

	grantCount, regrant := m.spokes.markGranted(entry)
	if regrant {
		slog.Warn("backup grant re-issued",
			"run_id", entry.id,
			"node_id", nodeID,
			"kind", kind,
			"grant_count", grantCount,
		)
	}

	if entry.kind == dn.WorkBackupRun {
		startUnix := m.Clock.Now().Unix()
		if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
			_, err := r.TransitionBackupRun(entry.run.ID, entry.run.LeaseToken, dbackup.EventStart, runPatch(&startUnix, nil, 0, "", ""))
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
	entry, ok := m.spokes.getWork(rep.RunID)
	if !ok {
		return fault.New(fault.NotFound, "backup work %q not active", rep.RunID)
	}
	if entry.nodeID != nodeID {
		return fault.New(fault.Denied, "backup work %q does not belong to node %q", rep.RunID, nodeID)
	}

	if entry.kind == dn.WorkBackupRestore {
		return m.handleSpokeRestoreReport(entry, rep)
	}

	switch rep.Phase {
	case "running":
		until := m.Clock.Now().Unix() + int64(leaseDuration.Seconds())
		return m.Store.Write(ctx, func(r port.BackupRepo) error {
			_, err := r.RenewBackupLease(entry.policy.ID, entry.run.LeaseToken, until)
			return err
		})

	case "relay_ready":
		if entry.target.TransferMode != dbackup.TransferHubRelay {
			return fault.New(fault.Invalid, "relay_ready report not allowed for transfer_mode %q", entry.target.TransferMode)
		}
		if m.Relay == nil {
			return fault.New(fault.Internal, "node stream relay not configured")
		}
		return m.completeHubRelayBackup(ctx, entry, rep)

	case "succeeded":
		if entry.target.TransferMode != dbackup.TransferDirect {
			return fault.New(fault.Invalid, "direct succeeded report not allowed for transfer_mode %q", entry.target.TransferMode)
		}
		return m.finalizeSpokeBackupSuccess(ctx, entry, rep.ManifestSHA256, rep.CiphertextSHA256, rep.CiphertextBytes)

	case "failed", "cancelled":
		return m.finalizeSpokeBackupFailure(ctx, entry, rep.Phase, rep.ErrorCode, rep.ErrorDetail)

	default:
		return fault.New(fault.Invalid, "unknown backup report phase %q", rep.Phase)
	}
}

func (m *Module) completeHubRelayBackup(ctx context.Context, entry *spokeWorkEntry, rep port.BackupNodeReport) error {
	runCtx := entry.ctx
	if ctx != nil {
		// Propagate caller cancellation as well.
		var cancel context.CancelFunc
		runCtx, cancel = context.WithCancel(entry.ctx)
		go func() {
			select {
			case <-ctx.Done():
				cancel()
			case <-runCtx.Done():
			}
		}()
		defer cancel()
	}

	cap, err := m.authorizeHubTarget(entry.target, scopeHubRelay{})
	if err != nil {
		cctx, cancel := cleanupContext(dbCommitTimeout)
		defer cancel()
		_ = m.finalizeSpokeBackupFailure(cctx, entry, "failed", "target_open_failed", err.Error())
		return err
	}
	bs, err := m.openTargetStore(runCtx, cap)
	if err != nil {
		cctx, cancel := cleanupContext(dbCommitTimeout)
		defer cancel()
		_ = m.finalizeSpokeBackupFailure(cctx, entry, "failed", "target_open_failed", err.Error())
		return err
	}

	putOpts := port.PutOptions{CreateOnly: entry.target.ConditionalCreate == dbackup.ConditionalRequired}
	if lockCfg, lerr := dbackup.ParseRetentionLock(entry.target.RetentionLockJSON, entry.target.Kind); lerr == nil && lockCfg.Mode == "s3_object_lock" && lockCfg.Days > 0 {
		putOpts.Retention = &port.BlobRetention{
			Mode:        lockCfg.LockMode,
			RetainUntil: m.Clock.Now().UTC().Add(time.Duration(lockCfg.Days) * 24 * time.Hour),
		}
	}

	pr, pw := io.Pipe()
	pullErrCh := make(chan error, 1)
	var pulledBytes int64
	var pulledSHA string
	go func() {
		n, sha, perr := m.Relay.PullBackupBlob(runCtx, entry.nodeID, entry.id, rep.RelayToken, rep.CiphertextSHA256, pw)
		pulledBytes = n
		pulledSHA = sha
		_ = pw.CloseWithError(perr)
		pullErrCh <- perr
	}()

	meta, putErr := bs.PutStream(runCtx, entry.objectKey, pr, putOpts)
	_ = pr.Close()
	pullErr := <-pullErrCh
	if pullErr != nil {
		phase := "failed"
		if errors.Is(pullErr, context.Canceled) {
			phase = "cancelled"
		}
		cctx, cancel := cleanupContext(dbCommitTimeout)
		defer cancel()
		_ = m.finalizeSpokeBackupFailure(cctx, entry, phase, "relay_pull_failed", pullErr.Error())
		return pullErr
	}
	if putErr != nil {
		phase := "failed"
		if errors.Is(putErr, context.Canceled) {
			phase = "cancelled"
		}
		cctx, cancel := cleanupContext(dbCommitTimeout)
		defer cancel()
		_ = m.finalizeSpokeBackupFailure(cctx, entry, phase, "upload_failed", putErr.Error())
		return putErr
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
		SnapshotID:         entry.snapshotID,
		PolicyID:           entry.policy.ID,
		ObjectKey:          entry.objectKey,
		HeaderSHA256:       rep.HeaderSHA256,
		PayloadSHA256:      rep.PayloadSHA256,
		CiphertextSHA256:   cipherSHA,
		CiphertextBytes:    cipherBytes,
		CreatedAt:          m.Clock.Now().Unix(),
		PrevManifestSHA256: entry.prevManifestSHA,
	}
	manifestBytes, manifestSHA, err := m.Codec.MarshalManifest(manifest)
	if err != nil {
		cctx, cancel := cleanupContext(dbCommitTimeout)
		defer cancel()
		_ = m.finalizeSpokeBackupFailure(cctx, entry, "failed", "manifest_marshal_failed", err.Error())
		return err
	}
	if _, err := bs.PutStream(runCtx, entry.manifestKey, bytes.NewReader(manifestBytes), putOpts); err != nil {
		_ = m.deleteBlobBounded(bs, entry.objectKey)
		cctx, cancel := cleanupContext(dbCommitTimeout)
		defer cancel()
		_ = m.finalizeSpokeBackupFailure(cctx, entry, "failed", "manifest_upload_failed", err.Error())
		return err
	}

	return m.finalizeSpokeBackupSuccess(ctx, entry, manifestSHA, cipherSHA, cipherBytes)
}

func (m *Module) finalizeSpokeBackupSuccess(ctx context.Context, entry *spokeWorkEntry, manifestSHA, cipherSHA string, cipherBytes int64) error {
	m.spokes.deleteWork(entry.id)

	fin := m.Clock.Now().Unix()
	snap := dbackup.Snapshot{
		ID:                 entry.snapshotID,
		PolicyID:           entry.policy.ID,
		TargetID:           entry.target.ID,
		RunID:              entry.run.ID,
		ObjectKey:          entry.objectKey,
		ManifestKey:        entry.manifestKey,
		ManifestSHA256:     manifestSHA,
		PrevManifestSHA256: entry.prevManifestSHA,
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
		updated, err := r.TransitionBackupRun(entry.run.ID, entry.run.LeaseToken, dbackup.EventSucceed, runPatch(nil, &fin, cipherBytes, "", ""))
		if err != nil {
			return err
		}
		if !updated {
			return fault.New(fault.Conflict, "backup lease lost for run %q", entry.run.ID)
		}
		if err := r.InsertBackupSnapshot(snap); err != nil {
			return err
		}
		return r.UpdateBackupPolicyAfterRun(entry.policy.ID, fin, entry.policy.NextRunAt, 0, manifestSHA, fin)
	})
	if err == nil {
		m.resolveRunAlerts(ctx, entry.policy.ID, entry.target.ID)
		m.recordAudit(ctx, "backup-spoke", "system", "backup.run.finish", entry.run.ID, "ok", "",
			formatAuditDetail("policy=%s node=%s snapshot=%s bytes=%d", entry.policy.Name, entry.nodeID, snap.ID, cipherBytes))
		if m.Blobs != nil {
			prefix, perr := dbackup.TargetPrefix(entry.target)
			if perr != nil {
				slog.Warn("backup spoke retention skipped: target prefix failed",
					"event", "retention_prefix_failed",
					"policy_id", entry.policy.ID,
					"target_id", entry.target.ID,
					"error", redact.Line(perr.Error()),
				)
				m.recordAudit(ctx, "backup-retention", "system", "backup.retention.prepare", entry.policy.ID, "error", "retention_prefix_failed",
					formatAuditDetail("target=%s err=%v", entry.target.ID, perr))
			} else if cap, cerr := m.authorizeHubTarget(entry.target, scopePolicy{pol: entry.policy}); cerr == nil {
				store, serr := m.openTargetStore(ctx, cap)
				if serr != nil {
					slog.Warn("backup spoke retention skipped: open target store failed",
						"event", "retention_open_failed",
						"policy_id", entry.policy.ID,
						"target_id", entry.target.ID,
						"error", redact.Line(serr.Error()),
					)
					m.recordAudit(ctx, "backup-retention", "system", "backup.retention.prepare", entry.policy.ID, "error", "retention_open_failed",
						formatAuditDetail("target=%s err=%v", entry.target.ID, serr))
				} else {
					m.applyRetention(ctx, entry.policy, entry.target, store, prefix, entry.installationID)
				}
			} else if !errors.Is(cerr, ErrSpokeLocalTarget) {
				slog.Warn("backup spoke retention skipped: target access denied",
					"event", "retention_open_failed",
					"policy_id", entry.policy.ID,
					"target_id", entry.target.ID,
					"error", redact.Line(cerr.Error()),
				)
				m.recordAudit(ctx, "backup-retention", "system", "backup.retention.prepare", entry.policy.ID, "error", "retention_open_failed",
					formatAuditDetail("target=%s err=%v", entry.target.ID, cerr))
			}
		}
		_ = m.writeCleanup(func(r port.BackupRepo) error {
			return r.ReleaseBackupLease(entry.policy.ID, entry.run.LeaseToken)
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
func (m *Module) abandonSpokeBackupCommit(entry *spokeWorkEntry, cause error) {
	leaseLost := errors.Is(cause, fault.Conflict)
	if !leaseLost {
		fin := m.Clock.Now().Unix()
		detail := redact.Line(cause.Error())
		consecutive := 0
		if werr := m.writeCleanup(func(r port.BackupRepo) error {
			_, _ = r.TransitionBackupRun(entry.run.ID, entry.run.LeaseToken, dbackup.EventFail, runPatch(nil, &fin, 0, "commit_failed", detail))
			if cur, ok, err := r.GetBackupPolicy(entry.policy.ID); err == nil && ok {
				consecutive = cur.ConsecutiveFailures + 1
				_ = r.UpdateBackupPolicyAfterRun(cur.ID, fin, cur.NextRunAt, consecutive, cur.ChainHeadSHA256, fin)
			}
			return r.ReleaseBackupLease(entry.policy.ID, entry.run.LeaseToken)
		}); werr != nil {
			slog.Warn("backup spoke commit-failure convergence write failed",
				"event", "commit_failure_converge_failed",
				"run_id", entry.run.ID,
				"error", redact.Line(werr.Error()),
			)
		}
		cctx, cancel := cleanupContext(dbCommitTimeout)
		defer cancel()
		m.emitRunFailed(cctx, entry.policy, entry.target, consecutive, "commit_failed", detail)
	}
	actx, acancel := cleanupContext(dbCommitTimeout)
	defer acancel()
	m.recordAudit(actx, "backup-spoke", "system", "backup.run.finish", entry.run.ID, "error", "commit_failed",
		formatAuditDetail("policy=%s node=%s lease_lost=%t err=%v", entry.policy.Name, entry.nodeID, leaseLost, cause))

	if entry.target.TransferMode != dbackup.TransferHubRelay || m.Blobs == nil {
		return
	}
	// Only hub_relay uploads are performed by the Hub itself. Never delete an
	// object that a snapshot row (this run's or any other) already references.
	recorded := map[string]bool{}
	if rerr := m.readCleanup(func(r port.BackupRepo) error {
		snaps, err := r.ListBackupSnapshots(entry.policy.ID, true)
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
			"run_id", entry.run.ID,
			"error", redact.Line(rerr.Error()),
		)
		return
	}
	cap, cerr := m.authorizeHubTarget(entry.target, scopeHubRelay{})
	if cerr != nil {
		slog.Warn("backup spoke commit-failure rollback skipped: target access denied",
			"event", "commit_rollback_open_failed",
			"run_id", entry.run.ID,
			"target_id", entry.target.ID,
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
			"run_id", entry.run.ID,
			"target_id", entry.target.ID,
			"error", redact.Line(oerr.Error()),
		)
		return
	}
	for _, key := range []string{entry.manifestKey, entry.objectKey} {
		if key == "" || recorded[key] {
			continue
		}
		if derr := m.deleteBlobBounded(store, key); derr != nil {
			slog.Warn("backup spoke commit-failure rollback delete failed",
				"event", "commit_rollback_delete_failed",
				"run_id", entry.run.ID,
				"key", key,
				"error", redact.Line(derr.Error()),
			)
		}
	}
}

func (m *Module) finalizeSpokeBackupFailure(ctx context.Context, entry *spokeWorkEntry, phase, errCode, errDetail string) error {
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
		_, _ = r.TransitionBackupRun(entry.run.ID, entry.run.LeaseToken, ev, runPatch(nil, &fin, 0, errCode, errDetail))
		if st == dbackup.RunFailed {
			if cur, ok, err := r.GetBackupPolicy(entry.policy.ID); err == nil && ok {
				consecutive = cur.ConsecutiveFailures + 1
				_ = r.UpdateBackupPolicyAfterRun(cur.ID, fin, cur.NextRunAt, consecutive, cur.ChainHeadSHA256, fin)
			}
		}
		return r.ReleaseBackupLease(entry.policy.ID, entry.run.LeaseToken)
	})
	if st == dbackup.RunFailed {
		m.emitRunFailed(ctx, entry.policy, entry.target, consecutive, errCode, errDetail)
	}
	m.recordAudit(ctx, "backup-spoke", "system", "backup.run.finish", entry.run.ID, string(st), errCode,
		formatAuditDetail("policy=%s node=%s err=%s", entry.policy.Name, entry.nodeID, errDetail))
	entry.finish(fault.New(fault.Internal, "%s: %s", errCode, errDetail))
	return nil
}

func (m *Module) handleSpokeRestoreReport(entry *spokeWorkEntry, rep port.BackupNodeReport) error {
	m.spokes.deleteWork(entry.id)

	if rep.Phase == "succeeded" {
		entry.finish(nil)
		return nil
	}
	err := fault.New(fault.Internal, "%s: %s", rep.ErrorCode, rep.ErrorDetail)
	entry.finish(err)
	return nil
}

// StartSpokeRestore dispatches a WorkBackupRestore to nodeID (and pushes the
// ciphertext stream over StreamBlob 0x05 when transfer_mode == "hub_relay"),
// returning the restore work ID and a channel that receives the restore outcome.
func (m *Module) StartSpokeRestore(ctx context.Context, snapshotID, serviceName string, mounts []string, remaps []dn.RestoreRemap, createJSON []byte) (string, <-chan error, error) {
	var snap dbackup.Snapshot
	var pol dbackup.Policy
	var tg dbackup.Target
	var instID string
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var ok bool
		var err error
		snap, ok, err = r.GetBackupSnapshot(snapshotID)
		if err != nil {
			return err
		}
		if !ok || snap.DeletedAt != nil {
			return fault.New(fault.NotFound, "backup snapshot %q not found", snapshotID)
		}
		pol, ok, err = r.GetBackupPolicy(snap.PolicyID)
		if err != nil || !ok {
			return fault.New(fault.NotFound, "backup policy %q not found", snap.PolicyID)
		}
		tg, ok, err = r.GetBackupTarget(snap.TargetID)
		if err != nil || !ok {
			return fault.New(fault.NotFound, "backup target %q not found", snap.TargetID)
		}
		instID, err = r.InstallationID()
		return err
	}); err != nil {
		return "", nil, err
	}
	if pol.NodeID == nil || *pol.NodeID == "" {
		return "", nil, fault.New(fault.Invalid, "snapshot %q does not belong to a spoke policy", snapshotID)
	}
	nodeID := *pol.NodeID
	if m.Relay != nil && !m.Relay.IsNodeOnline(nodeID) {
		return "", nil, fault.New(fault.ServiceFailed, "spoke node %q is offline", nodeID)
	}

	restoreID := m.IDs.New()
	relayToken := m.IDs.Token()
	if tg.TransferMode == dbackup.TransferHubRelay {
		if m.Relay == nil {
			return "", nil, fault.New(fault.Internal, "node stream relay not configured")
		}
		cap, err := m.authorizeHubTarget(tg, scopeHubRelay{})
		if err != nil {
			return "", nil, err
		}
		bs, err := m.openTargetStore(ctx, cap)
		if err != nil {
			return "", nil, err
		}
		rc, meta, err := bs.GetStream(ctx, snap.ObjectKey)
		if err != nil {
			return "", nil, err
		}
		defer rc.Close()
		size := meta.Size
		if size <= 0 {
			size = snap.CiphertextBytes
		}
		if _, _, err := m.Relay.PushRestoreBlob(ctx, nodeID, restoreID, relayToken, snap.CiphertextSHA256, size, rc); err != nil {
			return "", nil, err
		}
	}

	rctx, cancel := context.WithCancel(ctx)
	entry := &spokeWorkEntry{
		id:             restoreID,
		kind:           dn.WorkBackupRestore,
		nodeID:         nodeID,
		snapshotID:     snap.ID,
		policy:         pol,
		target:         tg,
		objectKey:      snap.ObjectKey,
		ciphertextSHA:  snap.CiphertextSHA256,
		installationID: instID,
		serviceName:    serviceName,
		mounts:         mounts,
		remaps:         remaps,
		createJSON:     append([]byte(nil), createJSON...),
		relayToken:     relayToken,
		startedAt:      m.Clock.Now(),
		ctx:            rctx,
		cancel:         cancel,
		doneCh:         make(chan error, 1),
	}
	m.spokes.putWork(restoreID, entry)

	go func() {
		hard := time.NewTimer(spokeWorkHardTimeout)
		defer hard.Stop()
		select {
		case <-entry.ctx.Done():
			return
		case <-hard.C:
			cur, ok := m.spokes.takeWork(restoreID)
			if ok {
				cur.cancel()
				cur.finish(fault.New(fault.ServiceFailed, "spoke_timeout: spoke restore exceeded hard timeout"))
			}
		}
	}()

	return restoreID, entry.doneCh, nil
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

	// Local execution path (standalone or Hub local node): stream directly via HostStream -> ACBK -> BlobStore.
	if m.HostStream != nil && (pol.NodeID == nil || m.isLocalNode(*pol.NodeID)) {
		return m.runLocalServiceBackup(ctx, pol, tg, instID, spec)
	}

	// Remote Spoke path: dispatch WorkBackupRun and wait for completion.
	specBytes, _ := json.Marshal(spec)
	run, err := m.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, string(specBytes))
	if err != nil {
		return port.ServiceBackupResult{}, err
	}
	entry, _ := m.spokes.getWork(run.ID)
	if entry == nil {
		return port.ServiceBackupResult{}, fault.New(fault.Internal, "spoke backup run %q disappeared", run.ID)
	}
	select {
	case err := <-entry.doneCh:
		if err != nil {
			return port.ServiceBackupResult{}, err
		}
		var snap dbackup.Snapshot
		_ = m.Store.Read(ctx, func(r port.BackupRepo) error {
			snaps, err := r.ListBackupSnapshots(pol.ID, false)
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

func (m *Module) runLocalServiceBackup(ctx context.Context, pol dbackup.Policy, tg dbackup.Target, instID string, spec dbackup.SourceSpec) (port.ServiceBackupResult, error) {
	prefix, err := dbackup.TargetPrefix(tg)
	if err != nil {
		return port.ServiceBackupResult{}, err
	}
	targetKey, err := m.Sealer.Open(port.Binding{Table: "backup_targets", Row: tg.ID, Purpose: "backup-target-key"}, tg.TargetKeySealed)
	if err != nil {
		return port.ServiceBackupResult{}, fmt.Errorf("open target_key_sealed: %w", err)
	}
	defer clear(targetKey)

	cap, err := m.authorizeHubTarget(tg, scopeHubSelf{})
	if err != nil {
		return port.ServiceBackupResult{}, err
	}
	bs, err := m.openTargetStore(ctx, cap)
	if err != nil {
		return port.ServiceBackupResult{}, err
	}

	now := m.Clock.Now().Unix()
	runID := m.IDs.New()
	snapshotID := m.IDs.New()
	leaseToken := m.IDs.Token()
	pid := pol.ID
	run := dbackup.Run{
		ID:          runID,
		PolicyID:    &pid,
		PolicyName:  pol.Name,
		NodeID:      pol.NodeID,
		TriggerKind: dbackup.TriggerManual,
		State:       dbackup.RunRunning,
		LeaseToken:  leaseToken,
		StartedAt:   &now,
		CreatedAt:   now,
	}
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		if err := r.InsertBackupRun(run); err != nil {
			return err
		}
		ok, err := r.AcquireBackupLease(dbackup.Lease{
			PolicyID:    pol.ID,
			RunID:       runID,
			LeaseToken:  leaseToken,
			LeasedUntil: now + int64(leaseDuration.Seconds()),
		})
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.Conflict, "policy %q already has an active run", pol.Name)
		}
		return nil
	}); err != nil {
		return port.ServiceBackupResult{}, err
	}

	failLocal := func(code string, err error) (port.ServiceBackupResult, error) {
		fin := m.Clock.Now().Unix()
		_ = m.writeCleanup(func(r port.BackupRepo) error {
			_, _ = r.TransitionBackupRun(runID, leaseToken, dbackup.EventFail, runPatch(nil, &fin, 0, code, err.Error()))
			return r.ReleaseBackupLease(pol.ID, leaseToken)
		})
		return port.ServiceBackupResult{}, err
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
	objectKey, manifestKey, _ := dbackup.ObjectKeys(prefix, instID, pol.ID, snapshotID, now)
	putOpts := port.PutOptions{CreateOnly: tg.ConditionalCreate == dbackup.ConditionalRequired}
	if lockCfg, lerr := dbackup.ParseRetentionLock(tg.RetentionLockJSON, tg.Kind); lerr == nil && lockCfg.Mode == "s3_object_lock" && lockCfg.Days > 0 {
		putOpts.Retention = &port.BlobRetention{
			Mode:        lockCfg.LockMode,
			RetainUntil: m.Clock.Now().UTC().Add(time.Duration(lockCfg.Days) * 24 * time.Hour),
		}
	}

	pr, pw := io.Pipe()
	var encRes port.HubEncodeResult
	encErrCh := make(chan error, 1)
	go func() {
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
		_ = pw.CloseWithError(eerr)
		encErrCh <- eerr
	}()

	_, putErr := bs.PutStream(ctx, objectKey, pr, putOpts)
	_ = pr.Close()
	encErr := <-encErrCh
	if encErr != nil {
		return failLocal("encode_failed", encErr)
	}
	if putErr != nil {
		return failLocal("upload_failed", putErr)
	}

	prevSHA := pol.ChainHeadSHA256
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
		_ = m.deleteBlobBounded(bs, objectKey)
		return failLocal("manifest_marshal_failed", err)
	}
	if _, err := bs.PutStream(ctx, manifestKey, bytes.NewReader(manifestBytes), putOpts); err != nil {
		_ = m.deleteBlobBounded(bs, objectKey)
		return failLocal("manifest_upload_failed", err)
	}

	fin := m.Clock.Now().Unix()
	snap := dbackup.Snapshot{
		ID:                 snapshotID,
		PolicyID:           pol.ID,
		TargetID:           tg.ID,
		RunID:              runID,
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
		if _, err := r.TransitionBackupRun(runID, leaseToken, dbackup.EventSucceed, runPatch(nil, &fin, encRes.CiphertextBytes, "", "")); err != nil {
			return err
		}
		if err := r.InsertBackupSnapshot(snap); err != nil {
			return err
		}
		if err := r.UpdateBackupPolicyAfterRun(pol.ID, fin, pol.NextRunAt, 0, manifestSHA, fin); err != nil {
			return err
		}
		return r.ReleaseBackupLease(pol.ID, leaseToken)
	}); err != nil {
		return failLocal("commit_failed", err)
	}
	return port.ServiceBackupResult{
		RunID:           runID,
		SnapshotID:      snapshotID,
		ObjectKey:       objectKey,
		CiphertextBytes: encRes.CiphertextBytes,
	}, nil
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

	// Remote Spoke path: dispatch WorkBackupRestore and wait (mirrors RunServiceBackup).
	if pol.NodeID != nil && *pol.NodeID != "" && !m.isLocalNode(*pol.NodeID) {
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
			// Cancel exactly this restore; a concurrent restore of the same
			// snapshot must stay untouched.
			e, ok := m.spokes.takeWorkIfKind(restoreID, dn.WorkBackupRestore)
			if ok {
				e.cancel()
				e.finish(ctx.Err())
			}
			return port.ServiceRestoreResult{}, ctx.Err()
		}
	}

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

// hubTempDir returns the directory that gcLocalTempDir sweeps for stale Hub
// staging residuals: the Hub snapshotter's temp dir when wired, otherwise the
// system temp dir (which is also the production snapshotter's own fallback).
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
