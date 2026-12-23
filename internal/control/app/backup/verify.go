package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// verifySnapshotIntegrity performs Hub-side ciphertext integrity verification
// without any Recovery private key: existence, Content-Length, ACBK header
// validity, full-object ciphertext SHA-256, and manifest digest consistency.
func (m *Module) verifySnapshotIntegrity(ctx context.Context, snapshotID string) (dbackup.Snapshot, error) {
	var snap dbackup.Snapshot
	var tg dbackup.Target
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
		tg, ok, err = r.GetBackupTarget(snap.TargetID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "backup target %q not found", snap.TargetID)
		}
		return nil
	}); err != nil {
		return dbackup.Snapshot{}, err
	}

	store, err := m.openTargetStore(ctx, tg)
	if err != nil {
		return m.recordVerifyOutcome(ctx, snap, dbackup.VerifyFailed, err)
	}

	// 1. Object exists and Content-Length == ciphertext_bytes.
	headMeta, found, err := store.Head(ctx, snap.ObjectKey)
	if err != nil || !found {
		return m.recordVerifyOutcome(ctx, snap, dbackup.VerifyFailed, fmt.Errorf("snapshot object missing: %v", err))
	}
	if headMeta.Size != snap.CiphertextBytes {
		return m.recordVerifyOutcome(ctx, snap, dbackup.VerifyFailed, fmt.Errorf("size mismatch: got %d want %d", headMeta.Size, snap.CiphertextBytes))
	}

	// 2. Full stream download: validate header + compute ciphertext SHA-256.
	rc, _, err := store.GetStream(ctx, snap.ObjectKey)
	if err != nil {
		return m.recordVerifyOutcome(ctx, snap, dbackup.VerifyFailed, err)
	}
	hdr, headerSHA, cipherSHA, cipherBytes, verErr := m.Codec.VerifyCiphertextStream(rc)
	_ = rc.Close()
	if verErr != nil {
		return m.recordVerifyOutcome(ctx, snap, dbackup.VerifyFailed, verErr)
	}
	if hdr.SnapshotID != snap.ID || cipherBytes != snap.CiphertextBytes || cipherSHA != snap.CiphertextSHA256 {
		return m.recordVerifyOutcome(ctx, snap, dbackup.VerifyFailed, fmt.Errorf("ciphertext verification mismatch"))
	}

	// 3. Manifest object exists, digest matches manifest_sha256, and fields match.
	mrc, _, err := store.GetStream(ctx, snap.ManifestKey)
	if err != nil {
		return m.recordVerifyOutcome(ctx, snap, dbackup.VerifyFailed, err)
	}
	mraw, err := io.ReadAll(io.LimitReader(mrc, 128*1024))
	_ = mrc.Close()
	if err != nil {
		return m.recordVerifyOutcome(ctx, snap, dbackup.VerifyFailed, err)
	}
	sum := sha256.Sum256(mraw)
	if hex.EncodeToString(sum[:]) != snap.ManifestSHA256 {
		return m.recordVerifyOutcome(ctx, snap, dbackup.VerifyFailed, fmt.Errorf("manifest sha256 mismatch"))
	}
	manifest, err := m.Codec.UnmarshalManifest(mraw)
	if err != nil {
		return m.recordVerifyOutcome(ctx, snap, dbackup.VerifyFailed, err)
	}
	if manifest.HeaderSHA256 != headerSHA || manifest.CiphertextSHA256 != snap.CiphertextSHA256 || manifest.PrevManifestSHA256 != snap.PrevManifestSHA256 {
		return m.recordVerifyOutcome(ctx, snap, dbackup.VerifyFailed, fmt.Errorf("manifest fields mismatch"))
	}

	return m.recordVerifyOutcome(ctx, snap, dbackup.VerifyIntegrity, nil)
}

func (m *Module) recordVerifyOutcome(ctx context.Context, snap dbackup.Snapshot, next dbackup.VerifyState, cause error) (dbackup.Snapshot, error) {
	now := m.Clock.Now().Unix()
	// Keep verified_restore if already at verified_restore and integrity still passes.
	if snap.VerifyState == dbackup.VerifyRestore && next == dbackup.VerifyIntegrity {
		next = dbackup.VerifyRestore
	}
	if err := m.Store.Write(ctx, func(r port.BackupRepo) error {
		return r.UpdateBackupSnapshotVerify(snap.ID, next, now)
	}); err != nil {
		return dbackup.Snapshot{}, err
	}
	snap.VerifyState = next
	snap.VerifiedAt = &now
	return snap, cause
}
