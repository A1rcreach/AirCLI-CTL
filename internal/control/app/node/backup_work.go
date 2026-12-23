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
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

func (m *Module) registerRelayFile(token, filePath string) {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	if m.relayFiles == nil {
		m.relayFiles = map[string]string{}
	}
	m.relayFiles[token] = filePath
}

func (m *Module) lookupRelayFile(token string) (string, bool) {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	p, ok := m.relayFiles[token]
	return p, ok
}

func (m *Module) unregisterRelayFile(token string) string {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	p := m.relayFiles[token]
	delete(m.relayFiles, token)
	return p
}

func (m *Module) backupTempDir() string {
	if m.BackupTempDir != "" {
		return m.BackupTempDir
	}
	return os.TempDir()
}

// handleFetchBackupRelay serves an encrypted ACBK temp file to the Hub over
// StreamBlob (0x05) for transfer_mode == "hub_relay".
func (m *Module) handleFetchBackupRelay(_ context.Context, st net.Conn, hdr BlobHeader) {
	p, ok := m.lookupRelayFile(hdr.Archive)
	if !ok || p == "" {
		_ = api.WriteFrame(st, BlobAck{Error: "backup relay token not found"})
		return
	}
	f, err := os.Open(p)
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
	if hdr.Size < -1 || hdr.Size > maxBlobTotalSize {
		_ = api.WriteFrame(st, BlobAck{Error: "invalid blob size"})
		return
	}
	tmp, err := os.CreateTemp(m.backupTempDir(), "acbk-restore-*.tmp")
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
	m.registerRelayFile(hdr.Archive, tmpPath)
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
		tmp, err := os.CreateTemp(m.backupTempDir(), "acbk-relay-*.tmp")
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
		m.registerRelayFile(relayToken, tmpPath)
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
		tmpPath := m.unregisterRelayFile(meta.RestoreID)
		if tmpPath == "" {
			return reportFail("relay_missing", errors.New("hub_relay restore ciphertext not staged"))
		}
		defer os.Remove(tmpPath)
		f, err := os.Open(tmpPath)
		if err != nil {
			return reportFail("relay_open_failed", err)
		}
		cipherStream = f
	default:
		return reportFail("invalid_transfer_mode", fmt.Errorf("unsupported transfer_mode %q", grant.TransferMode))
	}
	defer cipherStream.Close()

	pr, pw := io.Pipe()
	decErrCh := make(chan error, 1)
	go func() {
		_, derr := m.BackupCodec.DecodeServiceStream(cipherStream, pw, targetKey)
		_ = pw.CloseWithError(derr)
		decErrCh <- derr
	}()

	_, restoreErr := m.HostBackup.StreamRestore(ctx, port.HostRestoreStreamRequest{
		SourceKind:  meta.SourceKind,
		ServiceName: meta.ServiceName,
		Mounts:      meta.Mounts,
	}, pr)
	_ = pr.Close()
	decErr := <-decErrCh
	if decErr != nil {
		return reportFail("decode_failed", decErr)
	}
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
