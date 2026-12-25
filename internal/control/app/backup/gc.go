package backup

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
)

// Package-level GC intervals so tests can shorten them deterministically.
var (
	gcInterval          = 1 * time.Hour
	gcUploadGracePeriod = 1 * time.Hour
)

// runGC cleans up expired incomplete multipart/staged uploads on enabled
// targets, stale local Hub temp residuals, and tombstones older than a
// policy's verified chain_anchor_sha256. Must only run while Active.
func (m *Module) runGC(ctx context.Context) {
	if m.Blobs == nil || m.Store == nil {
		return
	}
	now := m.Clock.Now()

	var (
		policies []dbackup.Policy
		targets  []dbackup.Target
		instID   string
		runs     []dbackup.Run
	)
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		if policies, err = r.ListBackupPolicies(); err != nil {
			return err
		}
		if targets, err = r.ListBackupTargets(); err != nil {
			return err
		}
		if instID, err = r.InstallationID(); err != nil {
			return err
		}
		runs, err = r.ListActiveBackupRuns()
		return err
	}); err != nil {
		return
	}

	targetByID := make(map[string]dbackup.Target, len(targets))
	for _, tg := range targets {
		targetByID[tg.ID] = tg
	}
	policyByID := make(map[string]dbackup.Policy, len(policies))
	enabledTargets := map[string]dbackup.Target{}
	boundPolicies := map[string][]dbackup.Policy{}
	for _, p := range policies {
		policyByID[p.ID] = p
		if !p.Enabled {
			continue
		}
		if tg, ok := targetByID[p.TargetID]; ok && tg.Enabled {
			enabledTargets[tg.ID] = tg
			boundPolicies[tg.ID] = append(boundPolicies[tg.ID], p)
		}
	}

	// Never abort uploads on a target with an active pending/running backup.
	busyTargets := map[string]bool{}
	hubBusy := false
	for _, run := range runs {
		if run.State != dbackup.RunPending && run.State != dbackup.RunRunning {
			continue
		}
		if run.PolicyID != nil {
			if p, ok := policyByID[*run.PolicyID]; ok {
				busyTargets[p.TargetID] = true
				if p.SourceKind == dbackup.SourceHubControl {
					hubBusy = true
				}
			}
		}
	}

	// 1. Abort expired incomplete uploads on enabled targets.
	for _, tg := range enabledTargets {
		if ctx.Err() != nil {
			return
		}
		if busyTargets[tg.ID] {
			continue
		}
		prefix, err := dbackup.TargetPrefix(tg)
		if err != nil {
			continue
		}
		cap, err := m.authorizeHubTarget(tg, scopeProbe{bound: boundPolicies[tg.ID]})
		if errors.Is(err, ErrSpokeLocalTarget) {
			continue
		}
		if err != nil {
			m.emitGCFailed(ctx, tg, true, err)
			m.recordAudit(ctx, "backup-gc", "system", "backup.gc", tg.ID, "error", "gc_open_failed", err.Error())
			continue
		}
		store, err := m.openTargetStore(ctx, cap)
		if err != nil {
			m.emitGCFailed(ctx, tg, true, err)
			m.recordAudit(ctx, "backup-gc", "system", "backup.gc", tg.ID, "error", "gc_open_failed", err.Error())
			continue
		}
		fullPrefix := instID + "/"
		if prefix != "" {
			fullPrefix = strings.Trim(prefix, "/") + "/" + instID + "/"
		}
		uploads, err := store.ListIncompleteUploads(ctx, fullPrefix)
		if err != nil {
			m.emitGCFailed(ctx, tg, true, err)
			m.recordAudit(ctx, "backup-gc", "system", "backup.gc", tg.ID, "error", "gc_list_failed", err.Error())
			continue
		}
		var hadErr bool
		for _, u := range uploads {
			if ctx.Err() != nil {
				return
			}
			if u.InitiatedAt.IsZero() || now.Sub(u.InitiatedAt) < gcUploadGracePeriod {
				continue
			}
			if err := store.AbortUpload(ctx, u); err != nil {
				hadErr = true
				slog.Warn("backup gc abort incomplete upload failed",
					"event", "gc_abort_failed",
					"target_id", tg.ID,
					"key", u.Key,
					"upload_id", u.UploadID,
					"error", redact.Line(err.Error()),
				)
				m.emitGCFailed(ctx, tg, true, err)
				m.recordAudit(ctx, "backup-gc", "system", "backup.gc.abort_upload", tg.ID, "error", "gc_abort_failed",
					formatAuditDetail("key=%s upload=%s err=%v", u.Key, u.UploadID, err))
				continue
			}
			m.gcAbortedTotal.Add(1)
			slog.Info("backup gc aborted incomplete upload",
				"event", "gc_upload_aborted",
				"target_id", tg.ID,
				"key", u.Key,
				"upload_id", u.UploadID,
			)
			m.recordAudit(ctx, "backup-gc", "system", "backup.gc.abort_upload", tg.ID, "ok", "",
				formatAuditDetail("key=%s upload=%s", u.Key, u.UploadID))
		}
		if !hadErr {
			m.resolveGCFailed(ctx, tg.ID)
		}
	}

	// 2. Clean tombstones strictly older than each policy's verified chain_anchor_sha256.
	for _, p := range policies {
		if ctx.Err() != nil {
			return
		}
		if !p.Enabled || p.ChainAnchorSHA256 == "" {
			continue
		}
		tg, ok := enabledTargets[p.TargetID]
		if !ok || busyTargets[tg.ID] {
			continue
		}
		m.gcPrunedTombstones(ctx, p, tg)
	}

	// 3. Clean stale local Hub backup staging directories when no Hub run is active.
	if !hubBusy {
		if dir, err := m.hubTempDir(); err == nil {
			m.gcLocalTempDir(ctx, dir, now)
		}
	}
}

func (m *Module) gcPrunedTombstones(ctx context.Context, p dbackup.Policy, tg dbackup.Target) {
	var all []dbackup.Snapshot
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		all, err = r.ListBackupSnapshots(p.ID, true)
		return err
	}); err != nil || len(all) == 0 {
		return
	}

	if p.ChainHeadSHA256 == "" {
		slog.Warn("backup gc skipped tombstone pruning: empty chain head",
			"event", "gc_tombstone_chain_broken",
			"policy_id", p.ID,
			"policy_name", p.Name,
			"target_id", tg.ID,
			"chain_anchor", p.ChainAnchorSHA256,
		)
		return
	}

	targetSnaps := filterSnapshotsByTarget(all, tg.ID)
	byManifest := make(map[string]dbackup.Snapshot, len(targetSnaps))
	for _, s := range targetSnaps {
		byManifest[s.ManifestSHA256] = s
	}

	// Walk from ChainHeadSHA256 back to ChainAnchorSHA256; everything visited
	// is still required for chain verification and MUST NOT be deleted.
	needed := map[string]bool{}
	cur := p.ChainHeadSHA256
	for steps := 0; steps <= len(targetSnaps) && cur != "" && cur != p.ChainAnchorSHA256; steps++ {
		if needed[cur] {
			break
		}
		needed[cur] = true
		s, ok := byManifest[cur]
		if !ok {
			break
		}
		cur = s.PrevManifestSHA256
	}
	if cur != p.ChainAnchorSHA256 {
		slog.Warn("backup gc aborted tombstone pruning: manifest chain did not reach anchor",
			"event", "gc_tombstone_chain_broken",
			"policy_id", p.ID,
			"policy_name", p.Name,
			"target_id", tg.ID,
			"chain_head", p.ChainHeadSHA256,
			"chain_anchor", p.ChainAnchorSHA256,
			"stopped_at", cur,
		)
		return
	}

	var stale []dbackup.Snapshot
	for _, s := range targetSnaps {
		if s.DeletedAt == nil || s.TombstoneKey == nil || *s.TombstoneKey == "" {
			continue
		}
		if needed[s.ManifestSHA256] {
			continue
		}
		stale = append(stale, s)
	}
	if len(stale) == 0 {
		return
	}
	cap, err := m.authorizeHubTarget(tg, scopePolicy{pol: p})
	if err != nil {
		return
	}
	store, err := m.openTargetStore(ctx, cap)
	if err != nil {
		return
	}
	for _, s := range stale {
		if ctx.Err() != nil {
			return
		}
		if err := store.Delete(ctx, *s.TombstoneKey); err == nil {
			if cerr := m.writeCleanup(func(r port.BackupRepo) error {
				return r.ClearBackupSnapshotTombstone(s.ID)
			}); cerr != nil {
				slog.Warn("backup gc clear tombstone key failed",
					"event", "gc_tombstone_clear_failed",
					"policy_id", p.ID,
					"snapshot_id", s.ID,
					"error", redact.Line(cerr.Error()),
				)
			}
			m.recordAudit(ctx, "backup-gc", "system", "backup.gc.tombstone", p.ID, "ok", "",
				formatAuditDetail("snapshot=%s tombstone=%s", s.ID, *s.TombstoneKey))
		}
	}
}

func (m *Module) gcLocalTempDir(ctx context.Context, dir string, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ctx.Err() != nil {
			return
		}
		if !isHubLocalTempResidual(ent.Name()) {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		full := filepath.Join(dir, ent.Name())
		latest := latestTreeModTime(full, info.ModTime())
		if now.Sub(latest) < gcUploadGracePeriod {
			continue
		}
		if err := os.RemoveAll(full); err == nil {
			m.recordAudit(ctx, "backup-gc", "system", "backup.gc.local_temp", ent.Name(), "ok", "",
				formatAuditDetail("removed stale staging entry %s", ent.Name()))
		}
	}
}

func latestTreeModTime(root string, fallback time.Time) time.Time {
	latest := fallback
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil && info.ModTime().After(latest) {
			latest = info.ModTime()
		}
		return nil
	})
	return latest
}

// isHubLocalTempResidual matches Hub-local staging leftovers that a crashed or
// SIGKILLed process may leave in the Hub temp dir: hub_control staging
// directories and decrypted service restore plaintext files.
func isHubLocalTempResidual(name string) bool {
	return strings.HasPrefix(name, "hub-backup-") ||
		strings.HasPrefix(name, "ctl-snap-") ||
		strings.HasPrefix(name, "acbk-plain-")
}
