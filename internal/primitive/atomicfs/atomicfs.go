// Package atomicfs provides durable atomic filesystem publication primitives
// (temp write + fsync + parent-dir fsync + single rename + cleanup on failure)
// and a generic stage -> verify -> commit -> compensate Ceremony primitive.
package atomicfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// SyncDir flushes directory metadata to durable storage.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// WriteFile writes data to a temporary file in target's parent directory,
// applies mode, fsyncs the file, atomically renames it over target, and fsyncs
// the parent directory. Any failure cleans up the temporary file.
func WriteFile(target string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".atomic-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	return SyncDir(dir)
}

// CopyFile streams src into a temporary file in dst's parent directory,
// applies mode, fsyncs the file, atomically renames it over dst, and fsyncs
// the parent directory.
func CopyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".atomic-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return SyncDir(dir)
}

// ResolvePath resolves symlinks along path; if the leaf does not exist yet,
// its nearest existing ancestor is resolved and the remaining suffix is joined.
func ResolvePath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var tail []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		tail = append(tail, filepath.Base(cur))
		if parent == cur {
			break
		}
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...)), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	return filepath.Clean(abs), nil
}

// CheckNoCollision verifies that none of paths refer to the same file via
// symlink resolution or inode identity (os.SameFile).
func CheckNoCollision(paths ...string) error {
	type entry struct {
		orig     string
		resolved string
		info     os.FileInfo
	}
	entries := make([]entry, 0, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		res, err := ResolvePath(p)
		if err != nil {
			return fmt.Errorf("resolve path %q: %w", p, err)
		}
		info, _ := os.Stat(res)
		for _, prev := range entries {
			if prev.resolved == res {
				return fmt.Errorf("path collision: %q and %q resolve to %q", prev.orig, p, res)
			}
			if prev.info != nil && info != nil && os.SameFile(prev.info, info) {
				return fmt.Errorf("path collision: %q and %q refer to the same file", prev.orig, p)
			}
		}
		entries = append(entries, entry{orig: p, resolved: res, info: info})
	}
	return nil
}

// FileSlot is a pre-flight reserved output slot in target's parent directory.
// Reserving a slot before an irreversible operation proves the parent directory
// exists and is writable and avoids creating half-written target files.
type FileSlot struct {
	target  string
	dir     string
	mode    os.FileMode
	tmp     *os.File
	tmpPath string
	done    bool
}

// ReserveSlot validates target and pre-allocates a mode-restricted temp file
// in target's parent directory.
func ReserveSlot(target string, mode os.FileMode) (*FileSlot, error) {
	if target == "" {
		return nil, errors.New("atomicfs: empty target path")
	}
	if st, err := os.Stat(target); err == nil && st.IsDir() {
		return nil, fmt.Errorf("atomicfs: target %q is a directory", target)
	}
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".slot-*")
	if err != nil {
		return nil, fmt.Errorf("reserve output slot in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	return &FileSlot{
		target:  target,
		dir:     dir,
		mode:    mode,
		tmp:     tmp,
		tmpPath: tmpPath,
	}, nil
}

// Commit writes data to the reserved slot, fsyncs, atomically renames it to
// target, and fsyncs the parent directory.
func (s *FileSlot) Commit(data []byte) error {
	if s == nil || s.done {
		return errors.New("atomicfs: slot already closed")
	}
	s.done = true
	if _, err := s.tmp.Write(data); err != nil {
		_ = s.tmp.Close()
		_ = os.Remove(s.tmpPath)
		return err
	}
	if err := s.tmp.Sync(); err != nil {
		_ = s.tmp.Close()
		_ = os.Remove(s.tmpPath)
		return err
	}
	if err := s.tmp.Close(); err != nil {
		_ = os.Remove(s.tmpPath)
		return err
	}
	if err := os.Rename(s.tmpPath, s.target); err != nil {
		_ = os.Remove(s.tmpPath)
		return err
	}
	return SyncDir(s.dir)
}

// Abort closes and deletes the reserved temporary file without touching target.
func (s *FileSlot) Abort() error {
	if s == nil || s.done {
		return nil
	}
	s.done = true
	closeErr := s.tmp.Close()
	rmErr := os.Remove(s.tmpPath)
	if errors.Is(rmErr, os.ErrNotExist) {
		rmErr = nil
	}
	return errors.Join(closeErr, rmErr)
}

// StageDir is an immutable staging directory under parent that is fsynced
// recursively before atomic publication.
type StageDir struct {
	parent string
	path   string
	done   bool
}

// NewStageDir creates a staging directory under parent with mode.
func NewStageDir(parent, prefix string, mode os.FileMode) (*StageDir, error) {
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, err
	}
	p, err := os.MkdirTemp(parent, prefix)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(p, mode); err != nil {
		_ = os.RemoveAll(p)
		return nil, err
	}
	return &StageDir{parent: parent, path: p}, nil
}

// Path returns the filesystem path of the staging directory.
func (d *StageDir) Path() string { return d.path }

// SyncTree fsyncs every regular file and directory within the staging tree.
func (d *StageDir) SyncTree() error {
	var dirs []string
	err := filepath.WalkDir(d.path, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if de.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		if de.Type().IsRegular() {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			serr := f.Sync()
			cerr := f.Close()
			if serr != nil {
				return serr
			}
			return cerr
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := SyncDir(dirs[i]); err != nil {
			return err
		}
	}
	return nil
}

// Publish fsyncs the staging tree and atomically renames it to target (which
// must not already exist as a non-empty directory).
func (d *StageDir) Publish(target string) error {
	if d.done {
		return errors.New("atomicfs: stage dir already finalized")
	}
	if err := d.SyncTree(); err != nil {
		_ = d.Abort()
		return err
	}
	if err := os.Rename(d.path, target); err != nil {
		_ = d.Abort()
		return err
	}
	d.done = true
	return SyncDir(filepath.Dir(target))
}

// SwapDir fsyncs the staging tree and atomically replaces target. It first
// tries Linux renameat2(RENAME_NOREPLACE), which publishes the stage when
// nothing exists at target; if target exists (including a dangling symlink)
// the kernel reports EEXIST and renameat2(RENAME_EXCHANGE) swaps stage and
// target with zero gap window. Deciding inside the rename syscalls leaves no
// check-then-rename window. Afterwards the parent directory is synced and the
// swapped-out old entry is removed; cleanup failures are returned.
func (d *StageDir) SwapDir(target string) error {
	if d.done {
		return errors.New("atomicfs: stage dir already finalized")
	}
	if err := d.SyncTree(); err != nil {
		_ = d.Abort()
		return err
	}
	parent := filepath.Dir(target)
	err := unix.Renameat2(unix.AT_FDCWD, d.path, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE)
	if err == nil {
		d.done = true
		return SyncDir(parent)
	}
	if !errors.Is(err, unix.EEXIST) {
		_ = d.Abort()
		return fmt.Errorf("atomicfs: publish dir %s -> %s: %w", d.path, target, err)
	}
	if err := unix.Renameat2(unix.AT_FDCWD, d.path, unix.AT_FDCWD, target, unix.RENAME_EXCHANGE); err != nil {
		_ = d.Abort()
		return fmt.Errorf("atomicfs: swap dir %s -> %s: %w", d.path, target, err)
	}
	d.done = true
	syncErr := SyncDir(parent)
	rmErr := os.RemoveAll(d.path)
	var sync2Err error
	if rmErr == nil {
		sync2Err = SyncDir(parent)
	}
	return errors.Join(syncErr, rmErr, sync2Err)
}

// Abort removes the staging directory if it has not been published.
func (d *StageDir) Abort() error {
	if d == nil || d.done {
		return nil
	}
	d.done = true
	return os.RemoveAll(d.path)
}

// Ceremony executes a 4-phase pre-flight commit protocol:
// Stage -> Verify -> Commit -> Compensate (on Verify or Commit failure).
type Ceremony[S, R any] struct {
	Stage      func(ctx context.Context) (S, error)
	Verify     func(ctx context.Context, staged S) error
	Commit     func(ctx context.Context, staged S) (R, error)
	Compensate func(ctx context.Context, staged S, cause error) error
}

// Run executes the ceremony. If Verify or Commit fails, Compensate (when set)
// is invoked and any compensation error is joined with the original failure.
func (c Ceremony[S, R]) Run(ctx context.Context) (R, error) {
	var zero R
	if c.Stage == nil || c.Commit == nil {
		return zero, errors.New("atomicfs: ceremony requires Stage and Commit")
	}
	staged, err := c.Stage(ctx)
	if err != nil {
		return zero, err
	}
	if c.Verify != nil {
		if err := c.Verify(ctx, staged); err != nil {
			if c.Compensate != nil {
				if cerr := c.Compensate(ctx, staged, err); cerr != nil {
					return zero, errors.Join(err, cerr)
				}
			}
			return zero, err
		}
	}
	res, err := c.Commit(ctx, staged)
	if err != nil {
		if c.Compensate != nil {
			if cerr := c.Compensate(ctx, staged, err); cerr != nil {
				return zero, errors.Join(err, cerr)
			}
		}
		return zero, err
	}
	return res, nil
}
