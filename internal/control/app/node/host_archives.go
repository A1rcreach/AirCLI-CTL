package node

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// BackupLink reads and stages service archives on the host agent over the
// control↔host link (the host's service backups directory). Control never opens host
// backup files itself. Transfers use bounded chunks that fit in MaxFrame.
type BackupLink interface {
	BackupReadRange(ctx context.Context, service, archive string, offset, limit int64) (data []byte, size int64, err error)
	BackupStageChunk(ctx context.Context, service, archive string, index, total int, data []byte, contentSHA256 string, remapsJSON []byte) error
	BackupRemove(ctx context.Context, service, archive string) error
}

// HostArchives implements ArchiveStore via the host channel without buffering
// whole archives in memory.
type HostArchives struct {
	Link BackupLink
}

type backupRangeReader struct {
	ctx     context.Context
	link    BackupLink
	service string
	archive string
	offset  int64
	size    int64
	hasSize bool
	buf     []byte
}

func (b *backupRangeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(b.buf) == 0 {
		if b.hasSize && b.offset >= b.size {
			return 0, io.EOF
		}
		chunk, size, err := b.link.BackupReadRange(b.ctx, b.service, b.archive, b.offset, api.ArchiveChunkBytes)
		if err != nil {
			return 0, err
		}
		b.size = size
		b.hasSize = true
		if len(chunk) == 0 {
			return 0, io.EOF
		}
		b.offset += int64(len(chunk))
		b.buf = chunk
	}
	n := copy(p, b.buf)
	b.buf = b.buf[n:]
	return n, nil
}

func (b *backupRangeReader) Close() error { return nil }

// OpenArchive returns a streaming reader over the host agent's archive file.
func (h *HostArchives) OpenArchive(ctx context.Context, service, archive string) (io.ReadCloser, error) {
	if h == nil || h.Link == nil {
		return nil, fault.User(fault.Invalid, "err.detail.node.archive_store_not_configured", nil, "archive store not configured")
	}
	return &backupRangeReader{ctx: ctx, link: h.Link, service: service, archive: archive}, nil
}

// StageRestoreStream streams r into backups/<service>/ in bounded chunks and
// stores remaps as a sidecar for service.restore. Does not start the service.
// On failure the host deletes the partial (no half archive left behind).
func (h *HostArchives) StageRestoreStream(ctx context.Context, service, archive string, size int64, r io.Reader, remaps []dn.RestoreRemap, contentSHA256, jobID string) error {
	if h == nil || h.Link == nil {
		return fault.User(fault.Invalid, "err.detail.node.archive_store_not_configured", nil, "archive store not configured")
	}
	if err := dn.RequireRestoreRemaps(remaps); err != nil {
		return err
	}
	knownTotal := 0
	if size >= 0 {
		knownTotal = int((size + int64(api.ArchiveChunkBytes) - 1) / int64(api.ArchiveChunkBytes))
		if knownTotal == 0 {
			knownTotal = 1
		}
	}

	hasher := sha256.New()
	readChunk := func() ([]byte, error) {
		buf := make([]byte, api.ArchiveChunkBytes)
		n, err := io.ReadFull(r, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return nil, err
		}
		if n > 0 {
			_, _ = hasher.Write(buf[:n])
		}
		return buf[:n], nil
	}

	cur, err := readChunk()
	if err != nil {
		_ = h.Link.BackupRemove(context.WithoutCancel(ctx), service, archive)
		return err
	}
	for index := 0; ; index++ {
		next, err := readChunk()
		if err != nil {
			_ = h.Link.BackupRemove(context.WithoutCancel(ctx), service, archive)
			return err
		}
		isLast := len(next) == 0
		total := knownTotal
		if total <= 0 {
			if isLast {
				total = index + 1
			} else {
				total = index + 2
			}
		}
		var rj []byte
		if index == 0 {
			side := dn.RemapsSidecar{JobID: jobID, ContentSHA256: contentSHA256, Remaps: remaps}
			rj, err = json.Marshal(side)
			if err != nil {
				_ = h.Link.BackupRemove(context.WithoutCancel(ctx), service, archive)
				return err
			}
		}
		sha := ""
		if isLast {
			sum := hex.EncodeToString(hasher.Sum(nil))
			if contentSHA256 != "" && sum != contentSHA256 {
				_ = h.Link.BackupRemove(context.WithoutCancel(ctx), service, archive)
				return fault.User(fault.Invalid, "err.detail.node.content_hash_mismatch", nil, "content hash mismatch")
			}
			sha = sum
		}
		if err := h.Link.BackupStageChunk(ctx, service, archive, index, total, cur, sha, rj); err != nil {
			_ = h.Link.BackupRemove(context.WithoutCancel(ctx), service, archive)
			return err
		}
		if isLast {
			break
		}
		cur = next
	}
	return nil
}

// AbortStagedRestore removes a staged archive, remaps sidecar and any partial.
func (h *HostArchives) AbortStagedRestore(ctx context.Context, service, archive string) error {
	if h == nil || h.Link == nil {
		return fault.User(fault.Invalid, "err.detail.node.archive_store_not_configured", nil, "archive store not configured")
	}
	return h.Link.BackupRemove(ctx, service, archive)
}
