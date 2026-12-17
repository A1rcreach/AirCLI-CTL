package node

import (
	"context"
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// BackupLink reads and stages service archives on the host agent over the
// control↔host link (the host's service backups directory). Control never opens host
// backup files itself. Transfers use scan-style chunks that fit in MaxFrame.
type BackupLink interface {
	BackupReadRange(ctx context.Context, service, archive string, offset, limit int64) (data []byte, size int64, err error)
	BackupStageChunk(ctx context.Context, service, archive string, index, total int, data []byte, contentSHA256 string, remapsJSON []byte) error
	BackupRemove(ctx context.Context, service, archive string) error
}

// HostArchives implements ArchiveStore via the host channel.
type HostArchives struct {
	Link BackupLink
}

func (h *HostArchives) ReadArchive(ctx context.Context, service, archive string) ([]byte, error) {
	if h == nil || h.Link == nil {
		return nil, faultInvalid("archive store not configured")
	}
	var out []byte
	var offset int64
	for {
		chunk, size, err := h.Link.BackupReadRange(ctx, service, archive, offset, api.ArchiveChunkBytes)
		if err != nil {
			return nil, err
		}
		out = append(out, chunk...)
		offset += int64(len(chunk))
		if offset >= size || len(chunk) == 0 {
			break
		}
	}
	return out, nil
}

// StageRestore writes the archive under backups/<service>/ in chunks and
// stores remaps as a sidecar for service.restore. Does not start the service.
// On failure the host deletes the partial (no half archive left behind).
func (h *HostArchives) StageRestore(ctx context.Context, service, archive string, data []byte, remaps []dn.RestoreRemap, jobID string) error {
	if h == nil || h.Link == nil {
		return faultInvalid("archive store not configured")
	}
	if err := dn.RequireRestoreRemaps(remaps); err != nil {
		return faultInvalid("%s", err.Error())
	}
	side := dn.RemapsSidecar{JobID: jobID, ContentSHA256: sha256hex.Sum(data), Remaps: remaps}
	remapsJSON, err := json.Marshal(side)
	if err != nil {
		return err
	}
	sum := side.ContentSHA256
	total := (len(data) + api.ArchiveChunkBytes - 1) / api.ArchiveChunkBytes
	if total == 0 {
		total = 1
	}
	for i := 0; i < total; i++ {
		start := i * api.ArchiveChunkBytes
		end := start + api.ArchiveChunkBytes
		if end > len(data) {
			end = len(data)
		}
		var rj []byte
		sha := ""
		if i == 0 {
			rj = remapsJSON
		}
		if i == total-1 {
			sha = sum
		}
		if err := h.Link.BackupStageChunk(ctx, service, archive, i, total, data[start:end], sha, rj); err != nil {
			return err
		}
	}
	return nil
}

func (h *HostArchives) StageRestoreChunk(ctx context.Context, service, archive string, index, total int, data []byte, remaps []dn.RestoreRemap, contentSHA256, jobID string) error {
	if h == nil || h.Link == nil {
		return faultInvalid("archive store not configured")
	}
	var rj []byte
	if index == 0 && (len(remaps) > 0 || jobID != "" || contentSHA256 != "") {
		side := dn.RemapsSidecar{JobID: jobID, ContentSHA256: contentSHA256, Remaps: remaps}
		var err error
		rj, err = json.Marshal(side)
		if err != nil {
			return err
		}
	}
	return h.Link.BackupStageChunk(ctx, service, archive, index, total, data, contentSHA256, rj)
}

// AbortStagedRestore removes a staged archive, remaps sidecar and any partial.
func (h *HostArchives) AbortStagedRestore(ctx context.Context, service, archive string) error {
	if h == nil || h.Link == nil {
		return faultInvalid("archive store not configured")
	}
	return h.Link.BackupRemove(ctx, service, archive)
}
