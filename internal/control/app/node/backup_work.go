package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

type relayFileEntry struct {
	path  string
	jobID string
}

func (m *Module) registerRelayFile(token, jobID, filePath string) {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	if m.relayFiles == nil {
		m.relayFiles = map[string]relayFileEntry{}
	}
	if prev, ok := m.relayFiles[token]; ok && prev.path != "" && prev.path != filePath {
		_ = os.Remove(prev.path)
	}
	m.relayFiles[token] = relayFileEntry{path: filePath, jobID: jobID}
}

// cleanupRelayTempDir removes orphaned acbk relay/restore temp files left by a
// prior process crash in the module's dedicated BackupTempDir.
func (m *Module) cleanupRelayTempDir(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "acbk-relay-") && !strings.HasPrefix(name, "acbk-restore-") && !strings.HasPrefix(name, "acbk-plain-") {
			continue
		}
		_ = os.Remove(filepath.Join(dir, name))
	}
}

func (m *Module) lookupRelayFile(token string) (relayFileEntry, bool) {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	e, ok := m.relayFiles[token]
	return e, ok
}

func (m *Module) unregisterRelayFile(token string) relayFileEntry {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	e := m.relayFiles[token]
	delete(m.relayFiles, token)
	return e
}

func (m *Module) backupTempDir() (string, error) {
	dir := strings.TrimSpace(m.BackupTempDir)
	if dir == "" {
		return "", fault.New(fault.Internal, "node backup temp directory is not configured")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("prepare backup temp dir: %w", err)
	}
	m.relayCleanupOnce.Do(func() { m.cleanupRelayTempDir(dir) })
	return dir, nil
}

// handleFetchBackupRelay serves an encrypted ACBK temp file to the Hub over
// StreamBlob (0x05) for transfer_mode == "hub_relay".
func (m *Module) handleFetchBackupRelay(_ context.Context, st net.Conn, hdr BlobHeader) {
	entry, ok := m.lookupRelayFile(hdr.Archive)
	if !ok || entry.path == "" {
		_ = api.WriteFrame(st, BlobAck{Error: "backup relay token not found"})
		return
	}
	if hdr.JobID == "" || entry.jobID != hdr.JobID {
		_ = api.WriteFrame(st, BlobAck{Error: "backup relay job_id mismatch"})
		return
	}
	f, err := os.Open(entry.path)
	if err != nil {
		_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
		return
	}
	defer f.Close()
	if err := api.WriteFrame(st, BlobAck{OK: true}); err != nil {
		return
	}
	n, sum, err := writeBlobStream(st, f)
	if err != nil {
		_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
		return
	}
	_ = api.WriteFrame(st, BlobAck{OK: true, Size: n, ContentSHA256: sum})
}

// handlePushBackupRestore receives an encrypted ACBK stream pushed by the Hub
// over StreamBlob (0x05) into a restricted 0600 temp file for hub_relay restore.
func (m *Module) handlePushBackupRestore(_ context.Context, st net.Conn, hdr BlobHeader) {
	if hdr.Archive == "" {
		_ = api.WriteFrame(st, BlobAck{Error: "restore relay token required"})
		return
	}
	if hdr.JobID == "" {
		_ = api.WriteFrame(st, BlobAck{Error: "restore job_id required"})
		return
	}
	if hdr.Size < -1 || hdr.Size > maxBlobTotalSize {
		_ = api.WriteFrame(st, BlobAck{Error: "invalid blob size"})
		return
	}
	tmpDir, err := m.backupTempDir()
	if err != nil {
		_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
		return
	}
	tmp, err := os.CreateTemp(tmpDir, "acbk-restore-*.tmp")
	if err != nil {
		_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
		return
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
		return
	}
	h := sha256.New()
	br := &blobFrameReader{r: st, h: h}
	n, err := io.Copy(tmp, br)
	if err != nil {
		if !br.eof {
			_, _ = io.Copy(io.Discard, br)
		}
		cleanup()
		_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
		return
	}
	if !br.eof {
		_, _ = io.Copy(io.Discard, br)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
		return
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if hdr.ContentSHA256 != "" && sum != hdr.ContentSHA256 {
		_ = os.Remove(tmpPath)
		_ = api.WriteFrame(st, BlobAck{Error: "content hash mismatch"})
		return
	}
	if hdr.Size > 0 && n != hdr.Size {
		_ = os.Remove(tmpPath)
		_ = api.WriteFrame(st, BlobAck{Error: "blob size mismatch"})
		return
	}
	m.registerRelayFile(hdr.Archive, hdr.JobID, tmpPath)
	_ = api.WriteFrame(st, BlobAck{OK: true, Size: n, ContentSHA256: sum})
}

// ExecuteBackupWork runs WorkBackupRun or WorkBackupRestore on a Spoke (or local Hub).
func (m *Module) ExecuteBackupWork(ctx context.Context, peer SessionPeer, nodeID string, item api.NodeWorkItem) error {
	switch dn.WorkKind(item.Kind) {
	case dn.WorkBackupRun:
		return m.executeBackupRun(ctx, peer, nodeID, item)
	case dn.WorkBackupRestore:
		return m.executeBackupRestore(ctx, peer, nodeID, item)
	default:
		return fmt.Errorf("unexpected backup work kind %q", item.Kind)
	}
}

func (m *Module) executeBackupRun(ctx context.Context, peer SessionPeer, nodeID string, item api.NodeWorkItem) error {
	var meta dn.BackupRunWorkMeta
	if err := jsonstrict.Decode([]byte(item.MetaJSON), &meta); err != nil {
		return err
	}
	reportFail := func(code string, err error) error {
		phase := "failed"
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			phase = "cancelled"
			code = "cancelled"
		}
		detail := ""
		if err != nil {
			detail = err.Error()
		}
		_ = peer.BackupReport(context.WithoutCancel(ctx), api.NodeBackupReportParams{
			NodeID:      nodeID,
			RunID:       meta.RunID,
			Kind:        string(dn.WorkBackupRun),
			Phase:       phase,
			ErrorCode:   code,
			ErrorDetail: detail,
		})
		return err
	}

	if m.HostBackup == nil || m.BackupCodec == nil {
		return reportFail("spoke_unconfigured", errors.New("spoke backup streamer or codec not configured"))
	}

	grant, err := peer.BackupGrant(ctx, api.NodeBackupGrantParams{
		NodeID: nodeID,
		RunID:  meta.RunID,
		Kind:   string(dn.WorkBackupRun),
	})
	if err != nil {
		return reportFail("grant_failed", err)
	}

	targetKey, err := base64.StdEncoding.DecodeString(grant.TargetKeyBase64)
	if err != nil || len(targetKey) != 32 {
		clear(targetKey)
		return reportFail("invalid_grant", errors.New("invalid target_key in backup grant"))
	}
	defer clear(targetKey)

	spec, err := dbackup.ParseSourceSpec(dbackup.SourceKind(grant.SourceKind), grant.SourceSpecJSON)
	if err != nil {
		return reportFail("invalid_source_spec", err)
	}

	hostStream, err := m.HostBackup.StreamBackup(ctx, port.HostBackupStreamRequest{
		SourceKind:  grant.SourceKind,
		ServiceName: spec.ServiceName,
		Mounts:      spec.Mounts,
		Paths:       spec.Paths,
	})
	if err != nil {
		return reportFail("host_stream_failed", err)
	}
	defer hostStream.Close()

	encParams := port.ServiceEncodeParams{
		SnapshotID:     grant.SnapshotID,
		PolicyID:       grant.PolicyID,
		SourceKind:     grant.SourceKind,
		NodeID:         nodeID,
		CreatedAt:      m.now(),
		InstallationID: grant.InstallationID,
		TargetKey:      targetKey,
	}

	switch dbackup.TransferMode(grant.TransferMode) {
	case dbackup.TransferDirect:
		if m.BackupBlobs == nil {
			return reportFail("spoke_unconfigured", errors.New("spoke blobstore factory not configured"))
		}
		var targetSecret []byte
		if grant.TargetSecretBase64 != "" {
			targetSecret, err = base64.StdEncoding.DecodeString(grant.TargetSecretBase64)
			if err != nil {
				return reportFail("invalid_grant", errors.New("invalid target_secret in backup grant"))
			}
			defer clear(targetSecret)
		}
		tg := dbackup.Target{
			Kind:              dbackup.TargetKind(grant.TargetKind),
			ConfigJSON:        grant.TargetConfigJSON,
			TransferMode:      dbackup.TransferDirect,
			NetworkScope:      dbackup.NetworkScope(grant.TargetNetworkScope),
			ConditionalCreate: dbackup.ConditionalCreate(grant.TargetConditionalCreate),
			RetentionLockJSON: grant.TargetRetentionLockJSON,
		}
		bs, err := m.BackupBlobs.Open(ctx, tg, targetSecret)
		if err != nil {
			return reportFail("target_open_failed", err)
		}
		putOpts := port.PutOptions{CreateOnly: tg.ConditionalCreate == dbackup.ConditionalRequired}
		if lockCfg, lerr := dbackup.ParseRetentionLock(tg.RetentionLockJSON, tg.Kind); lerr == nil && lockCfg.Mode == "s3_object_lock" && lockCfg.Days > 0 {
			putOpts.Retention = &port.BlobRetention{
				Mode:        lockCfg.LockMode,
				RetainUntil: time.Unix(m.now(), 0).UTC().Add(time.Duration(lockCfg.Days) * 24 * time.Hour),
			}
		}

		pr, pw := io.Pipe()
		var encRes port.HubEncodeResult
		encErrCh := make(chan error, 1)
		go func() {
			var eerr error
			encRes, eerr = m.BackupCodec.EncodeServiceStream(pw, hostStream, encParams)
			_ = pw.CloseWithError(eerr)
			encErrCh <- eerr
		}()

		_, putErr := bs.PutStream(ctx, grant.ObjectKey, pr, putOpts)
		_ = pr.Close()
		encErr := <-encErrCh
		if encErr != nil {
			return reportFail("encode_failed", encErr)
		}
		if putErr != nil {
			return reportFail("upload_failed", putErr)
		}

		manifest := port.ACBKManifest{
			SnapshotID:         grant.SnapshotID,
			PolicyID:           grant.PolicyID,
			ObjectKey:          grant.ObjectKey,
			HeaderSHA256:       encRes.HeaderSHA256,
			PayloadSHA256:      encRes.PayloadSHA256,
			CiphertextSHA256:   encRes.CiphertextSHA256,
			CiphertextBytes:    encRes.CiphertextBytes,
			CreatedAt:          encParams.CreatedAt,
			PrevManifestSHA256: grant.PrevManifestSHA256,
		}
		manifestBytes, manifestSHA, err := m.BackupCodec.MarshalManifest(manifest)
		if err != nil {
			return reportFail("manifest_marshal_failed", err)
		}
		if _, err := bs.PutStream(ctx, grant.ManifestKey, bytes.NewReader(manifestBytes), putOpts); err != nil {
			return reportFail("manifest_upload_failed", err)
		}

		return peer.BackupReport(ctx, api.NodeBackupReportParams{
			NodeID:             nodeID,
			RunID:              meta.RunID,
			Kind:               string(dn.WorkBackupRun),
			Phase:              "succeeded",
			SnapshotID:         grant.SnapshotID,
			ObjectKey:          grant.ObjectKey,
			ManifestKey:        grant.ManifestKey,
			HeaderSHA256:       encRes.HeaderSHA256,
			PayloadSHA256:      encRes.PayloadSHA256,
			ManifestSHA256:     manifestSHA,
			PrevManifestSHA256: grant.PrevManifestSHA256,
			CiphertextSHA256:   encRes.CiphertextSHA256,
			CiphertextBytes:    encRes.CiphertextBytes,
		})

	case dbackup.TransferHubRelay:
		// Defense in depth: Spoke must never hold external target credentials in hub_relay mode.
		if grant.TargetSecretBase64 != "" || grant.TargetConfigJSON != "" {
			return reportFail("credential_isolation_violation", errors.New("hub_relay grant must not carry external target credentials"))
		}
		tmpDir, err := m.backupTempDir()
		if err != nil {
			return reportFail("temp_dir_unconfigured", err)
		}
		tmp, err := os.CreateTemp(tmpDir, "acbk-relay-*.tmp")
		if err != nil {
			return reportFail("temp_file_failed", err)
		}
		tmpPath := tmp.Name()
		defer func() {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}()
		if err := tmp.Chmod(0o600); err != nil {
			return reportFail("temp_file_failed", err)
		}

		encRes, err := m.BackupCodec.EncodeServiceStream(tmp, hostStream, encParams)
		if err != nil {
			return reportFail("encode_failed", err)
		}
		if err := tmp.Close(); err != nil {
			return reportFail("temp_file_failed", err)
		}

		relayToken := m.Env.IDs.Token()
		m.registerRelayFile(relayToken, meta.RunID, tmpPath)
		defer m.unregisterRelayFile(relayToken)

		if err := peer.BackupReport(ctx, api.NodeBackupReportParams{
			NodeID:             nodeID,
			RunID:              meta.RunID,
			Kind:               string(dn.WorkBackupRun),
			Phase:              "relay_ready",
			RelayToken:         relayToken,
			SnapshotID:         grant.SnapshotID,
			ObjectKey:          grant.ObjectKey,
			ManifestKey:        grant.ManifestKey,
			HeaderSHA256:       encRes.HeaderSHA256,
			PayloadSHA256:      encRes.PayloadSHA256,
			PrevManifestSHA256: grant.PrevManifestSHA256,
			CiphertextSHA256:   encRes.CiphertextSHA256,
			CiphertextBytes:    encRes.CiphertextBytes,
		}); err != nil {
			return reportFail("relay_failed", err)
		}
		return nil

	default:
		return reportFail("invalid_transfer_mode", fmt.Errorf("unsupported transfer_mode %q", grant.TransferMode))
	}
}

func (m *Module) executeBackupRestore(ctx context.Context, peer SessionPeer, nodeID string, item api.NodeWorkItem) error {
	var meta dn.BackupRestoreWorkMeta
	if err := jsonstrict.Decode([]byte(item.MetaJSON), &meta); err != nil {
		return err
	}
	reportFail := func(code string, err error) error {
		detail := ""
		if err != nil {
			detail = err.Error()
		}
		_ = peer.BackupReport(context.WithoutCancel(ctx), api.NodeBackupReportParams{
			NodeID:      nodeID,
			RunID:       meta.RestoreID,
			Kind:        string(dn.WorkBackupRestore),
			Phase:       "failed",
			ErrorCode:   code,
			ErrorDetail: detail,
		})
		return err
	}

	if m.HostBackup == nil || m.BackupCodec == nil {
		return reportFail("spoke_unconfigured", errors.New("spoke backup streamer or codec not configured"))
	}

	grant, err := peer.BackupGrant(ctx, api.NodeBackupGrantParams{
		NodeID: nodeID,
		RunID:  meta.RestoreID,
		Kind:   string(dn.WorkBackupRestore),
	})
	if err != nil {
		return reportFail("grant_failed", err)
	}
	targetKey, err := base64.StdEncoding.DecodeString(grant.TargetKeyBase64)
	if err != nil || len(targetKey) != 32 {
		clear(targetKey)
		return reportFail("invalid_grant", errors.New("invalid target_key in restore grant"))
	}
	defer clear(targetKey)

	var cipherStream io.ReadCloser
	switch dbackup.TransferMode(grant.TransferMode) {
	case dbackup.TransferDirect:
		if m.BackupBlobs == nil {
			return reportFail("spoke_unconfigured", errors.New("spoke blobstore factory not configured"))
		}
		var targetSecret []byte
		if grant.TargetSecretBase64 != "" {
			targetSecret, err = base64.StdEncoding.DecodeString(grant.TargetSecretBase64)
			if err != nil {
				return reportFail("invalid_grant", errors.New("invalid target_secret in restore grant"))
			}
			defer clear(targetSecret)
		}
		tg := dbackup.Target{
			Kind:              dbackup.TargetKind(grant.TargetKind),
			ConfigJSON:        grant.TargetConfigJSON,
			TransferMode:      dbackup.TransferDirect,
			NetworkScope:      dbackup.NetworkScope(grant.TargetNetworkScope),
			ConditionalCreate: dbackup.ConditionalCreate(grant.TargetConditionalCreate),
			RetentionLockJSON: grant.TargetRetentionLockJSON,
		}
		bs, err := m.BackupBlobs.Open(ctx, tg, targetSecret)
		if err != nil {
			return reportFail("target_open_failed", err)
		}
		rc, _, err := bs.GetStream(ctx, grant.ObjectKey)
		if err != nil {
			return reportFail("download_failed", err)
		}
		cipherStream = rc
	case dbackup.TransferHubRelay:
		if grant.TargetSecretBase64 != "" || grant.TargetConfigJSON != "" {
			return reportFail("credential_isolation_violation", errors.New("hub_relay restore grant must not carry external target credentials"))
		}
		if meta.RelayToken == "" {
			return reportFail("relay_token_missing", errors.New("hub_relay restore requires relay_token"))
		}
		entry := m.unregisterRelayFile(meta.RelayToken)
		if entry.path == "" {
			return reportFail("relay_missing", errors.New("hub_relay restore ciphertext not staged"))
		}
		defer os.Remove(entry.path)
		if entry.jobID != meta.RestoreID {
			return reportFail("relay_job_mismatch", errors.New("hub_relay restore job_id mismatch"))
		}
		f, err := os.Open(entry.path)
		if err != nil {
			return reportFail("relay_open_failed", err)
		}
		cipherStream = f
	default:
		return reportFail("invalid_transfer_mode", fmt.Errorf("unsupported transfer_mode %q", grant.TransferMode))
	}
	defer cipherStream.Close()

	tmpDir, terr := m.backupTempDir()
	if terr != nil {
		return reportFail("temp_dir_unconfigured", terr)
	}
	// Decrypt + AEAD-verify into a restricted temp file BEFORE touching live data.
	plainPath, derr := decryptSpokeACBKToTemp(m.BackupCodec, cipherStream, targetKey, tmpDir)
	if derr != nil {
		return reportFail("decode_failed", derr)
	}
	defer os.Remove(plainPath)
	pf, err := os.Open(plainPath)
	if err != nil {
		return reportFail("plain_open_failed", err)
	}
	defer pf.Close()

	var createJSON []byte
	if meta.CreateJSON != "" {
		createJSON = []byte(meta.CreateJSON)
	}
	_, restoreErr := m.HostBackup.StreamRestore(ctx, port.HostRestoreStreamRequest{
		SourceKind:  meta.SourceKind,
		ServiceName: meta.ServiceName,
		Mounts:      meta.Mounts,
		CreateJSON:  createJSON,
	}, pf)
	if restoreErr != nil {
		return reportFail("restore_failed", restoreErr)
	}

	return peer.BackupReport(ctx, api.NodeBackupReportParams{
		NodeID:     nodeID,
		RunID:      meta.RestoreID,
		Kind:       string(dn.WorkBackupRestore),
		Phase:      "succeeded",
		SnapshotID: meta.SnapshotID,
	})
}

func decryptSpokeACBKToTemp(codec port.BackupCodec, r io.Reader, targetKey []byte, dir string) (string, error) {
	tmp, err := os.CreateTemp(dir, "acbk-plain-*.tar")
	if err != nil {
		return "", err
	}
	path := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(path)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return "", err
	}
	_, derr := codec.DecodeServiceStream(r, tmp, targetKey)
	if cerr := tmp.Close(); derr == nil && cerr != nil {
		derr = cerr
	}
	if derr != nil {
		_ = os.Remove(path)
		return "", derr
	}
	return path, nil
}
