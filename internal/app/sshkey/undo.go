package sshkey

// The compensator for the authorized_keys backup this module records.

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

const undoKeysRestore = "sshkey.keys_restore"

// keysBackup restores a user's authorized_keys (Backup=="" → empty file),
// written with the user's identity.
type keysBackup struct {
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Home   string `json:"home"`
	Backup string `json:"backup,omitempty"`
}

// RegisterCompensators registers the key undo kind with j.
func (m *Module) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoKeysRestore, func(ctx context.Context, k keysBackup) error {
		content := ""
		if k.Backup != "" {
			b, err := j.ReadBackup(k.Backup, "")
			if err != nil {
				return err
			}
			content = string(b)
		}
		return m.Dropped.WriteKeys(ctx, port.Cred{UID: k.UID, GID: k.GID}, k.Home, content)
	})
}
