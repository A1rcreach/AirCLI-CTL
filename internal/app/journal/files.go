package journal

// The file compensators belong to the journal itself: backups live under
// its backup root, and every module that touches files records them.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
)

// File compensator kinds.
const (
	FileRestore = "file.restore" // Path ← Backup (Backup=="" → remove Path)
	FileRemove  = "file.remove"
	DirsRemove  = "dirs.remove" // deepest first, only if empty
)

// MaxBackup bounds a backup read at undo time.
const MaxBackup = 16 << 20

// FileBackup is the payload of FileRestore.
type FileBackup struct {
	Path   string `json:"path"`
	Backup string `json:"backup,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Mode   uint32 `json:"mode,omitempty"`
	UID    int    `json:"uid,omitempty"`
	GID    int    `json:"gid,omitempty"`
}

// RemoveFile is the step that removes p.
func RemoveFile(p string) Step { return NewStep(FileRemove, p) }

// RemoveDirs is the step that removes paths (deepest first) when empty.
func RemoveDirs(paths []string) Step { return NewStep(DirsRemove, paths) }

func (j *Journal) registerFiles() {
	Compensate(j, FileRestore, func(_ context.Context, b FileBackup) error {
		if b.Backup == "" {
			return j.files.Remove(b.Path)
		}
		data, err := j.ReadBackup(b.Backup, b.SHA256)
		if err != nil {
			return err
		}
		return j.files.WriteFile(b.Path, data, b.Mode, b.UID, b.GID)
	})
	Compensate(j, FileRemove, func(_ context.Context, p string) error { return j.files.Remove(p) })
	Compensate(j, DirsRemove, func(_ context.Context, paths []string) error {
		for _, p := range paths {
			if err := j.files.RemoveEmptyDir(p); err != nil {
				return err
			}
		}
		return nil
	})
}

// Digest is the hex sha256 the journal records for a backup.
func Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ReadBackup reads a backup written by SaveBackup or BackupFile and checks
// it against its recorded digest (empty: unchecked).
func (j *Journal) ReadBackup(p, digest string) ([]byte, error) {
	b, _, err := j.files.ReadFile(p, MaxBackup)
	if err != nil {
		return nil, err
	}
	if digest != "" && Digest(b) != digest {
		return nil, fmt.Errorf("backup %s does not match its recorded sha256", p)
	}
	return b, nil
}

// BackupFile snapshots abs into the operation's backup directory and
// returns the FileRestore step that puts it back (or removes abs when it
// did not exist). The caller persists the step with Undo before writing.
func (o *Op) BackupFile(abs string) (Step, error) {
	data, fi, err := o.j.files.ReadFile(abs, MaxBackup)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return NewStep(FileRestore, FileBackup{Path: abs}), nil
		}
		return Step{}, err
	}
	dir, err := o.BackupDir()
	if err != nil {
		return Step{}, err
	}
	o.seq++
	b := path.Join(dir, fmt.Sprintf("%02d-%s", o.seq, path.Base(abs)))
	if err := o.j.files.CreateExcl(b, data, 0o600, 0, 0); err != nil {
		return Step{}, err
	}
	return NewStep(FileRestore, FileBackup{Path: abs, Backup: b, SHA256: Digest(data), Mode: fi.Mode, UID: int(fi.UID), GID: int(fi.GID)}), nil
}
