package node

import (
	"context"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
)

// BackupLink reads and stages service archives on the host agent over the
// control↔host link (layout backups directory). Control never opens host
// backup files itself.
type BackupLink interface {
	BackupRead(ctx context.Context, service, archive string) ([]byte, error)
	BackupStage(ctx context.Context, service, archive string, data []byte) error
}

// HostArchives implements ArchiveStore via the host channel.
type HostArchives struct {
	Link BackupLink
}

func (h *HostArchives) ReadArchive(ctx context.Context, service, archive string) ([]byte, error) {
	if h == nil || h.Link == nil {
		return nil, faultInvalid("archive store not configured")
	}
	return h.Link.BackupRead(ctx, service, archive)
}

// StageRestore writes the archive under backups/<service>/ without starting
// the service. Remaps are required by the restore job policy and applied later
// by the existing service.restore path when an administrator confirms.
func (h *HostArchives) StageRestore(ctx context.Context, service, archive string, data []byte, remaps []dn.RestoreRemap) error {
	_ = remaps
	if h == nil || h.Link == nil {
		return faultInvalid("archive store not configured")
	}
	return h.Link.BackupStage(ctx, service, archive, data)
}
