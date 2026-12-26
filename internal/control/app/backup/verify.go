package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/bounded"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
)

// verifySnapshotIntegrity performs Hub-side ciphertext integrity verification
// without any Recovery private key: existence, Content-Length, ACBK header
// validity, full-object ciphertext SHA-256, manifest digest consistency, and
// manifest hash-chain continuity (including tombstones back to chain_anchor).
func (m *Module) verifySnapshotIntegrity(ctx context.Context, snapshotID string) (dbackup.Snapshot, error) {
	var (
		snap     dbackup.Snapshot
		pol      dbackup.Policy
		tg       dbackup.Target
		allSnaps []dbackup.Snapshot
	)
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
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "backup policy %q not found", snap.PolicyID)
		}
		tg, ok, err = r.GetBackupTarget(snap.TargetID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "backup target %q not found", snap.TargetID)
		}
		allSnaps, err = r.ListBackupSnapshots(snap.PolicyID, true)
		return err
	}); err != nil {
		return dbackup.Snapshot{}, err
	}

	cap, err := m.authorizeHubTarget(tg, scopePolicy{pol: pol})
	if errors.Is(err, ErrSpokeLocalTarget) {
		return snap, err
	}
	if err != nil {
		return m.recordVerifyOutcome(ctx, pol, tg, snap, dbackup.VerifyFailed, err)
	}
	store, err := m.openTargetStore(ctx, cap)
	if err != nil {
		return m.recordVerifyOutcome(ctx, pol, tg, snap, dbackup.VerifyFailed, err)
	}

	// 1. Object exists and Content-Length == ciphertext_bytes.
	headMeta, found, err := store.Head(ctx, snap.ObjectKey)
	if err != nil || !found {
		return m.recordVerifyOutcome(ctx, pol, tg, snap, dbackup.VerifyFailed, fmt.Errorf("snapshot object missing: %v", err))
	}
	if headMeta.Size != snap.CiphertextBytes {
		return m.recordVerifyOutcome(ctx, pol, tg, snap, dbackup.VerifyFailed, fmt.Errorf("size mismatch: got %d want %d", headMeta.Size, snap.CiphertextBytes))
	}

	// 2. Full stream download: validate header + AEAD stream frame boundaries + ciphertext SHA-256.
	rc, _, err := store.GetStream(ctx, snap.ObjectKey)
	if err != nil {
		return m.recordVerifyOutcome(ctx, pol, tg, snap, dbackup.VerifyFailed, err)
	}
	hdr, headerSHA, cipherSHA, cipherBytes, verErr := m.Codec.VerifyCiphertextStream(rc)
	_ = rc.Close()
	if verErr != nil {
		return m.recordVerifyOutcome(ctx, pol, tg, snap, dbackup.VerifyFailed, verErr)
	}
	if hdr.SnapshotID != snap.ID || cipherBytes != snap.CiphertextBytes || cipherSHA != snap.CiphertextSHA256 {
		return m.recordVerifyOutcome(ctx, pol, tg, snap, dbackup.VerifyFailed, fmt.Errorf("ciphertext verification mismatch"))
	}

	// 3. Manifest object exists, digest matches manifest_sha256, and fields match.
	manifest, err := m.fetchAndVerifyManifest(ctx, store, snap.ManifestKey, snap.ManifestSHA256)
	if err != nil {
		return m.recordVerifyOutcome(ctx, pol, tg, snap, dbackup.VerifyFailed, err)
	}
	if manifest.HeaderSHA256 != headerSHA || manifest.CiphertextSHA256 != snap.CiphertextSHA256 || manifest.PrevManifestSHA256 != snap.PrevManifestSHA256 {
		return m.recordVerifyOutcome(ctx, pol, tg, snap, dbackup.VerifyFailed, fmt.Errorf("manifest fields mismatch"))
	}

	// 4. Verify manifest hash-chain continuity (including tombstones) back to chain_anchor_sha256 or Genesis,
	// strictly scoped to snap.TargetID so snapshots from previous targets cannot pollute the chain.
	targetSnaps := filterSnapshotsByTarget(allSnaps, snap.TargetID)
	if err := m.verifyManifestChain(ctx, store, pol, manifest.PrevManifestSHA256, targetSnaps); err != nil {
		return m.recordVerifyOutcome(ctx, pol, tg, snap, dbackup.VerifyFailed, err)
	}

	return m.recordVerifyOutcome(ctx, pol, tg, snap, dbackup.VerifyIntegrity, nil)
}

func (m *Module) fetchAndVerifyManifest(ctx context.Context, store port.BlobStore, key, expectedSHA string) (port.ACBKManifest, error) {
	mrc, _, err := store.GetStream(ctx, key)
	if err != nil {
		return port.ACBKManifest{}, fmt.Errorf("fetch manifest %s: %w", key, err)
	}
	mraw, err := bounded.ReadAll(mrc, 128*1024)
	_ = mrc.Close()
	if err != nil {
		return port.ACBKManifest{}, fmt.Errorf("read manifest %s: %w", key, err)
	}
	sum := sha256.Sum256(mraw)
	if hex.EncodeToString(sum[:]) != expectedSHA {
		return port.ACBKManifest{}, fmt.Errorf("manifest sha256 mismatch for %s", key)
	}
	manifest, err := m.Codec.UnmarshalManifest(mraw)
	if err != nil {
		return port.ACBKManifest{}, fmt.Errorf("unmarshal manifest %s: %w", key, err)
	}
	return manifest, nil
}

const maxManifestChainDepth = 100000

func filterSnapshotsByTarget(allSnaps []dbackup.Snapshot, targetID string) []dbackup.Snapshot {
	out := make([]dbackup.Snapshot, 0, len(allSnaps))
	for _, s := range allSnaps {
		if s.TargetID == targetID {
			out = append(out, s)
		}
	}
	return out
}

func (m *Module) verifyManifestChain(ctx context.Context, store port.BlobStore, pol dbackup.Policy, startPrev string, targetSnaps []dbackup.Snapshot) error {
	stopAnchor := pol.ChainAnchorSHA256
	if stopAnchor == "" {
		stopAnchor = hashchain.Genesis
	}
	byManifest := make(map[string]dbackup.Snapshot, len(targetSnaps))
	for _, s := range targetSnaps {
		byManifest[s.ManifestSHA256] = s
	}

	maxSteps := len(byManifest)
	if maxSteps > maxManifestChainDepth {
		maxSteps = maxManifestChainDepth
	}
	visited := map[string]bool{}
	cur := startPrev
	for steps := 0; ; steps++ {
		if cur == hashchain.Genesis || (stopAnchor != "" && cur == stopAnchor) {
			return nil
		}
		if cur == "" {
			return fmt.Errorf("manifest chain broken: empty predecessor digest")
		}
		if steps > maxSteps {
			return fmt.Errorf("manifest chain exceeded max depth %d", maxSteps)
		}
		if visited[cur] {
			return fmt.Errorf("manifest chain cycle detected at %s", cur)
		}
		visited[cur] = true
		pred, ok := byManifest[cur]
		if !ok {
			return fmt.Errorf("manifest chain broken: missing predecessor %s (suspected external deletion)", cur)
		}
		if pred.DeletedAt == nil {
			pm, err := m.fetchAndVerifyManifest(ctx, store, pred.ManifestKey, pred.ManifestSHA256)
			if err != nil {
				return fmt.Errorf("manifest chain broken at snapshot %s: %w", pred.ID, err)
			}
			if pm.PrevManifestSHA256 != pred.PrevManifestSHA256 {
				return fmt.Errorf("manifest chain prev mismatch at snapshot %s", pred.ID)
			}
			cur = pm.PrevManifestSHA256
			continue
		}
		if pred.TombstoneKey == nil || *pred.TombstoneKey == "" {
			return fmt.Errorf("manifest chain broken: deleted snapshot %s missing tombstone key", pred.ID)
		}
		trc, _, err := store.GetStream(ctx, *pred.TombstoneKey)
		if err != nil {
			return fmt.Errorf("manifest chain broken: tombstone %s missing: %w", *pred.TombstoneKey, err)
		}
		traw, err := bounded.ReadAll(trc, 64*1024)
		_ = trc.Close()
		if err != nil {
			return fmt.Errorf("manifest chain broken: read tombstone %s: %w", *pred.TombstoneKey, err)
		}
		tomb, err := m.Codec.UnmarshalTombstone(traw)
		if err != nil {
			return fmt.Errorf("manifest chain broken: invalid tombstone %s: %w", *pred.TombstoneKey, err)
		}
		if tomb.SnapshotID != pred.ID || tomb.ManifestSHA256 != pred.ManifestSHA256 || tomb.PrevManifestSHA256 != pred.PrevManifestSHA256 {
			return fmt.Errorf("manifest chain broken: tombstone %s digest mismatch", *pred.TombstoneKey)
		}
		cur = tomb.PrevManifestSHA256
	}
}

// computeNewChainAnchor walks the verified manifest linked list from startManifest
// back to currentAnchor (or Genesis when currentAnchor is empty), scoped strictly
// to targetID. It returns a new chain_anchor_sha256 only when the chain is
// continuous and the oldest alive snapshot's predecessor is strictly ahead of
// currentAnchor (monotonic advancement, immune to same-second timestamps).
func computeNewChainAnchor(targetID, startManifest, currentAnchor string, allSnaps []dbackup.Snapshot) string {
	if startManifest == "" {
		return ""
	}
	stopAnchor := currentAnchor
	if stopAnchor == "" {
		stopAnchor = hashchain.Genesis
	}
	targetSnaps := filterSnapshotsByTarget(allSnaps, targetID)
	byManifest := make(map[string]dbackup.Snapshot, len(targetSnaps))
	for _, s := range targetSnaps {
		byManifest[s.ManifestSHA256] = s
	}

	visited := make(map[string]bool, len(byManifest))
	var oldestAlive *dbackup.Snapshot
	cur := startManifest
	for steps := 0; steps <= len(byManifest) && steps <= maxManifestChainDepth; steps++ {
		if cur == stopAnchor {
			break
		}
		if cur == "" || visited[cur] {
			return ""
		}
		visited[cur] = true
		s, ok := byManifest[cur]
		if !ok {
			return ""
		}
		if s.DeletedAt == nil {
			snapCopy := s
			oldestAlive = &snapCopy
		}
		cur = s.PrevManifestSHA256
	}
	if cur != stopAnchor || oldestAlive == nil {
		return ""
	}
	candidate := oldestAlive.PrevManifestSHA256
	if candidate == "" {
		return ""
	}
	if currentAnchor == "" {
		if candidate == hashchain.Genesis || visited[candidate] {
			return candidate
		}
		return ""
	}
	if candidate != currentAnchor && visited[candidate] {
		return candidate
	}
	return ""
}

func (m *Module) recordVerifyOutcome(ctx context.Context, pol dbackup.Policy, tg dbackup.Target, snap dbackup.Snapshot, next dbackup.VerifyState, cause error) (dbackup.Snapshot, error) {
	now := m.Clock.Now().Unix()
	// Keep verified_restore if already at verified_restore and integrity still passes.
	if snap.VerifyState == dbackup.VerifyRestore && next == dbackup.VerifyIntegrity {
		next = dbackup.VerifyRestore
	}
	if err := dbackup.TransitionVerify(snap.VerifyState, next); err != nil {
		return dbackup.Snapshot{}, err
	}
	newAnchor := ""
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		updated, err := r.TransitionBackupSnapshotVerify(snap.ID, next, now)
		if err != nil {
			return err
		}
		if !updated {
			return fault.New(fault.Conflict, "snapshot %q verify state changed concurrently", snap.ID)
		}
		if next != dbackup.VerifyIntegrity && next != dbackup.VerifyRestore {
			return nil
		}
		curPol, ok, err := r.GetBackupPolicy(pol.ID)
		if err != nil || !ok || curPol.TargetID != snap.TargetID {
			return err
		}
		latestSnaps, err := r.ListBackupSnapshots(pol.ID, true)
		if err != nil {
			return err
		}
		candidate := computeNewChainAnchor(snap.TargetID, snap.ManifestSHA256, curPol.ChainAnchorSHA256, latestSnaps)
		if candidate != "" && candidate != curPol.ChainAnchorSHA256 {
			newAnchor = candidate
			return r.UpdateBackupPolicyChainAnchor(pol.ID, candidate, now)
		}
		return nil
	}); err != nil {
		return dbackup.Snapshot{}, err
	}
	snap.VerifyState = next
	snap.VerifiedAt = &now

	if next == dbackup.VerifyFailed {
		m.emitVerifyFailed(ctx, pol, tg, snap.ID, cause)
		m.recordAudit(ctx, "backup-verifier", "system", "backup.snapshot.verify", snap.ID, "error", "verify_failed",
			formatAuditDetail("policy=%s err=%v", pol.ID, cause))
	} else {
		m.resolveVerifyFailed(ctx, pol.ID)
		m.recordAudit(ctx, "backup-verifier", "system", "backup.snapshot.verify", snap.ID, "ok", "",
			formatAuditDetail("policy=%s state=%s anchor=%s", pol.ID, next, newAnchor))
	}
	return snap, cause
}

// startPolicyVerifyAsync launches a scheduled background ciphertext integrity
// verification run for the latest alive snapshot of policy p.
func (m *Module) startPolicyVerifyAsync(ctx context.Context, p dbackup.Policy, tg dbackup.Target, scheduledFor *int64) (dbackup.Run, error) {
	if _, err := m.authorizeHubTarget(tg, scopePolicy{pol: p}); errors.Is(err, ErrSpokeLocalTarget) {
		slog.Info("backup periodic verify skipped for spoke-local target",
			"event", "verify_skipped_spoke_local",
			"policy_id", p.ID,
			"target_id", tg.ID,
		)
		return dbackup.Run{}, err
	}
	now := m.Clock.Now()
	nowUnix := now.Unix()
	runID := m.IDs.New()
	leaseTok := m.IDs.Token()
	pid := p.ID
	run := dbackup.Run{
		ID:           runID,
		PolicyID:     &pid,
		PolicyName:   p.Name,
		NodeID:       p.NodeID,
		TriggerKind:  dbackup.TriggerVerify,
		ScheduledFor: scheduledFor,
		State:        dbackup.RunPending,
		LeaseToken:   leaseTok,
		CreatedAt:    nowUnix,
	}

	nextState, err := dbackup.TransitionRun(run.State, dbackup.EventStart)
	if err != nil {
		return dbackup.Run{}, err
	}
	run.State = nextState
	run.StartedAt = &nowUnix

	var acquired bool
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		if err := r.InsertBackupRun(run); err != nil {
			return err
		}
		ok, err := r.AcquireBackupLease(dbackup.Lease{
			PolicyID:    p.ID,
			RunID:       run.ID,
			LeaseToken:  leaseTok,
			LeasedUntil: now.Add(leaseDuration).Unix(),
		})
		if err != nil {
			return err
		}
		acquired = ok
		if !ok {
			fin := nowUnix
			_, _ = r.TransitionBackupRun(run.ID, leaseTok, dbackup.EventCancel, runPatch(run.StartedAt, &fin, 0, "conflict", "another run holds policy lease"))
		}
		return nil
	}); err != nil {
		return dbackup.Run{}, err
	}
	if !acquired {
		return dbackup.Run{}, fault.New(fault.Conflict, "backup policy %q already has a running job", p.Name)
	}

	// Derive from the module lifecycle context (like Hub/Spoke runs): detached
	// from the caller's request cancellation, but cancelled by Module.Stop.
	runCtx, cancel := context.WithCancel(m.sched.baseContext())
	if !m.trackInflightStart(run.ID, cancel) {
		cancel()
		fin := m.Clock.Now().Unix()
		_ = m.writeCleanup(func(r port.BackupRepo) error {
			_, _ = r.TransitionBackupRun(run.ID, leaseTok, dbackup.EventCancel, runPatch(run.StartedAt, &fin, 0, "cancelled", "backup module is shutting down"))
			return r.ReleaseBackupLease(p.ID, leaseTok)
		})
		return dbackup.Run{}, fault.New(fault.Conflict, "backup module is shutting down")
	}

	go func() {
		defer m.trackInflightEnd(run.ID)
		defer cancel()
		m.executePolicyVerify(runCtx, p, tg, run)
	}()
	return run, nil
}

func (m *Module) executePolicyVerify(ctx context.Context, p dbackup.Policy, tg dbackup.Target, run dbackup.Run) {
	renewDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(leaseRenewEvery)
		defer ticker.Stop()
		for {
			select {
			case <-renewDone:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = m.writeCleanup(func(r port.BackupRepo) error {
					_, err := r.RenewBackupLease(p.ID, run.LeaseToken, m.Clock.Now().Add(leaseDuration).Unix())
					return err
				})
			}
		}
	}()
	defer close(renewDone)

	finish := func(ev dbackup.RunEvent, errCode, errDetail string) {
		fin := m.Clock.Now().Unix()
		_ = m.writeCleanup(func(r port.BackupRepo) error {
			_, _ = r.TransitionBackupRun(run.ID, run.LeaseToken, ev, runPatch(run.StartedAt, &fin, 0, errCode, errDetail))
			return r.ReleaseBackupLease(p.ID, run.LeaseToken)
		})
	}

	if err := ctx.Err(); err != nil {
		finish(dbackup.EventCancel, "cancelled", err.Error())
		return
	}

	var snaps []dbackup.Snapshot
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		snaps, err = r.ListBackupSnapshots(p.ID, false)
		return err
	}); err != nil {
		if ctx.Err() != nil {
			finish(dbackup.EventCancel, "cancelled", ctx.Err().Error())
			return
		}
		finish(dbackup.EventFail, "verify_read_failed", err.Error())
		return
	}
	if len(snaps) == 0 {
		finish(dbackup.EventSucceed, "", "")
		return
	}

	// ListBackupSnapshots orders by created_at DESC; index 0 is the latest alive snapshot.
	latest := snaps[0]
	if _, err := m.verifySnapshotIntegrity(ctx, latest.ID); err != nil {
		if ctx.Err() != nil {
			finish(dbackup.EventCancel, "cancelled", ctx.Err().Error())
			return
		}
		if errors.Is(err, ErrSpokeLocalTarget) {
			slog.Info("backup periodic verify skipped for spoke-local target",
				"event", "verify_skipped_spoke_local",
				"policy_id", p.ID,
				"target_id", tg.ID,
				"snapshot_id", latest.ID,
			)
			finish(dbackup.EventSucceed, "", "")
			return
		}
		finish(dbackup.EventFail, "verify_failed", err.Error())
		return
	}
	finish(dbackup.EventSucceed, "", "")
}
