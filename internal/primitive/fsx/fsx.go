// Package fsx is the fd-based filesystem layer. Every path is resolved with
// openat2(RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS) (plus RESOLVE_BENEATH
// below an opened directory), so no symlink is ever followed and a path
// component swapped between check and use cannot redirect the operation.
package fsx

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"sync/atomic"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"golang.org/x/sys/unix"
)

const resolveFlags = unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

// UnsafeError reports a refused path (symlink, wrong owner, wrong mode…).
type UnsafeError struct {
	Path string
	Msg  string
}

func (e *UnsafeError) Error() string { return fmt.Sprintf("unsafe path %s: %s", e.Path, e.Msg) }

// Is reports the kind fault.SafetyCheck.
func (e *UnsafeError) Is(target error) bool { return target == fault.SafetyCheck }

func unsafe(p, format string, a ...any) error {
	return &UnsafeError{Path: p, Msg: fmt.Sprintf(format, a...)}
}

func wrap(p string, err error) error {
	switch {
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.EXDEV):
		return unsafe(p, "symlink or escape in path")
	case errors.Is(err, unix.ENOENT):
		return &os.PathError{Op: "open", Path: p, Err: os.ErrNotExist}
	case errors.Is(err, unix.EEXIST):
		return &os.PathError{Op: "create", Path: p, Err: os.ErrExist}
	}
	return &os.PathError{Op: "fsx", Path: p, Err: err}
}

// IsNotExist reports a missing path.
func IsNotExist(err error) bool { return errors.Is(err, os.ErrNotExist) }

// Dir is an open directory file descriptor.
type Dir struct {
	fd   int
	path string
}

// OpenDir opens an absolute directory path without following symlinks.
func OpenDir(abs string) (*Dir, error) {
	if !strings.HasPrefix(abs, "/") || path.Clean(abs) != abs {
		return nil, unsafe(abs, "not a normalized absolute path")
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, abs, &unix.OpenHow{
		Flags:   unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: resolveFlags,
	})
	if err != nil {
		return nil, wrap(abs, err)
	}
	return &Dir{fd: fd, path: abs}, nil
}

// Close releases the descriptor.
func (d *Dir) Close() error {
	if d == nil || d.fd < 0 {
		return nil
	}
	err := unix.Close(d.fd)
	d.fd = -1
	return err
}

// FD exposes the descriptor (for the platform layer only).
func (d *Dir) FD() int { return d.fd }

func (d *Dir) join(rel string) string { return path.Join(d.path, rel) }

func checkName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return unsafe(name, "invalid path component")
	}
	return nil
}

func (d *Dir) openat(rel string, flags uint64, mode uint64) (int, error) {
	fd, err := unix.Openat2(d.fd, rel, &unix.OpenHow{
		Flags:   flags | unix.O_CLOEXEC,
		Mode:    mode,
		Resolve: resolveFlags | unix.RESOLVE_BENEATH,
	})
	if err != nil {
		return -1, wrap(d.join(rel), err)
	}
	return fd, nil
}

// OpenDir opens a relative directory beneath d.
func (d *Dir) OpenDir(rel string) (*Dir, error) {
	fd, err := d.openat(rel, unix.O_DIRECTORY|unix.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	return &Dir{fd: fd, path: d.join(rel)}, nil
}

// Stat returns the directory's own stat.
func (d *Dir) Stat() (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstat(d.fd, &st)
	return st, err
}

// Lstat stats a single entry without following it.
func (d *Dir) Lstat(name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := checkName(name); err != nil {
		return st, err
	}
	if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return st, wrap(d.join(name), err)
	}
	return st, nil
}

// SetOwnerMode applies owner and mode to the directory itself via its fd.
func (d *Dir) SetOwnerMode(mode uint32, uid, gid int) error {
	if uid >= 0 || gid >= 0 {
		if err := unix.Fchown(d.fd, uid, gid); err != nil {
			return wrap(d.path, err)
		}
	}
	if err := unix.Fchmod(d.fd, mode); err != nil {
		return wrap(d.path, err)
	}
	return nil
}

// EnsureDir creates (or opens) a single child directory and enforces mode
// and ownership on the opened descriptor.
func (d *Dir) EnsureDir(name string, mode uint32, uid, gid int) (*Dir, bool, error) {
	if err := checkName(name); err != nil {
		return nil, false, err
	}
	created := true
	if err := unix.Mkdirat(d.fd, name, 0o700); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return nil, false, wrap(d.join(name), err)
		}
		created = false
	}
	child, err := d.OpenDir(name)
	if err != nil {
		return nil, false, err
	}
	if err := child.SetOwnerMode(mode, uid, gid); err != nil {
		child.Close()
		return nil, false, err
	}
	return child, created, nil
}

// ReadFile reads a regular single-link file beneath d (at most max bytes).
func (d *Dir) ReadFile(rel string, max int64) ([]byte, unix.Stat_t, error) {
	var st unix.Stat_t
	fd, err := d.openat(rel, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, st, err
	}
	f := os.NewFile(uintptr(fd), d.join(rel))
	defer f.Close()
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, st, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, st, unsafe(d.join(rel), "not a regular file")
	}
	if st.Nlink != 1 {
		return nil, st, unsafe(d.join(rel), "hard-linked file")
	}
	if st.Size > max {
		return nil, st, unsafe(d.join(rel), "file too large")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, st, err
	}
	if int64(len(data)) > max {
		return nil, st, unsafe(d.join(rel), "file too large")
	}
	return data, st, nil
}

var tmpSeq atomic.Uint64

// WriteFile atomically replaces name with data (temp file + renameat).
func (d *Dir) WriteFile(name string, data []byte, mode uint32, uid, gid int) error {
	if err := checkName(name); err != nil {
		return err
	}
	tmp := fmt.Sprintf(".%s.airctl-%d-%d", name, os.Getpid(), tmpSeq.Add(1))
	fd, err := d.openat(tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), d.join(tmp))
	fail := func(e error) error {
		f.Close()
		_ = unix.Unlinkat(d.fd, tmp, 0)
		return e
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if uid >= 0 || gid >= 0 {
		if err := unix.Fchown(fd, uid, gid); err != nil {
			return fail(err)
		}
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = unix.Unlinkat(d.fd, tmp, 0)
		return err
	}
	if err := unix.Renameat(d.fd, tmp, d.fd, name); err != nil {
		_ = unix.Unlinkat(d.fd, tmp, 0)
		return wrap(d.join(name), err)
	}
	return unix.Fsync(d.fd)
}

// CreateExcl creates a new file that must not exist.
func (d *Dir) CreateExcl(name string, data []byte, mode uint32, uid, gid int) error {
	if err := checkName(name); err != nil {
		return err
	}
	fd, err := d.openat(name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), d.join(name))
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if uid >= 0 || gid >= 0 {
		if err := unix.Fchown(fd, uid, gid); err != nil {
			return err
		}
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		return err
	}
	return f.Sync()
}

// OpenCreateExcl creates a new regular file that must not exist using
// O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW and sets its permissions to mode. If
// setting the mode fails, the created entry is unlinked before returning.
func (d *Dir) OpenCreateExcl(name string, mode uint32) (*os.File, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	fd, err := d.openat(name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(d.fd, name, 0)
		return nil, wrap(d.join(name), err)
	}
	return os.NewFile(uintptr(fd), d.join(name)), nil
}

// OpenWriter creates a new file (O_EXCL) and returns it for streaming writes.
func (d *Dir) OpenWriter(name string, mode uint32, uid, gid int) (*os.File, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	fd, err := d.openat(name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if uid >= 0 || gid >= 0 {
		if err := unix.Fchown(fd, uid, gid); err != nil {
			unix.Close(fd)
			return nil, err
		}
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), d.join(name)), nil
}

// Remove unlinks a file entry (missing is not an error).
func (d *Dir) Remove(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := unix.Unlinkat(d.fd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return wrap(d.join(name), err)
	}
	return nil
}

// RemoveSync unlinks a file entry (missing is not an error) and fsyncs the
// parent directory so the deletion is durable across power loss.
func (d *Dir) RemoveSync(name string) error {
	if err := d.Remove(name); err != nil {
		return err
	}
	if err := unix.Fsync(d.fd); err != nil {
		return wrap(d.path, err)
	}
	return nil
}

// RemoveDir removes an empty child directory (missing is not an error).
func (d *Dir) RemoveDir(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := unix.Unlinkat(d.fd, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return wrap(d.join(name), err)
	}
	return nil
}

// RemoveTree removes a child directory recursively without following links.
func (d *Dir) RemoveTree(name string) error {
	st, err := d.Lstat(name)
	if err != nil {
		if IsNotExist(err) {
			return nil
		}
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return d.Remove(name)
	}
	child, err := d.OpenDir(name)
	if err != nil {
		return err
	}
	names, err := child.Names()
	if err == nil {
		for _, n := range names {
			if err = child.RemoveTree(n); err != nil {
				break
			}
		}
	}
	child.Close()
	if err != nil {
		return err
	}
	return d.RemoveDir(name)
}

// Names lists directory entries.
func (d *Dir) Names() ([]string, error) {
	fd, err := unix.Openat(d.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), d.path)
	defer f.Close()
	return f.Readdirnames(-1)
}

// Rename moves an entry within d (no replace semantics beyond rename(2)).
func (d *Dir) Rename(from, to string) error {
	if err := checkName(from); err != nil {
		return err
	}
	if err := checkName(to); err != nil {
		return err
	}
	if err := unix.Renameat(d.fd, from, d.fd, to); err != nil {
		return wrap(d.join(to), err)
	}
	// the rename is durable once the directory is synced
	return unix.Fsync(d.fd)
}

// OpenParent opens the parent directory of abs and returns it with the base name.
func OpenParent(abs string) (*Dir, string, error) {
	if !strings.HasPrefix(abs, "/") || path.Clean(abs) != abs || abs == "/" {
		return nil, "", unsafe(abs, "not a normalized absolute file path")
	}
	d, err := OpenDir(path.Dir(abs))
	if err != nil {
		return nil, "", err
	}
	return d, path.Base(abs), nil
}

// ReadFileAt reads an absolute regular file without following symlinks.
func ReadFileAt(abs string, max int64) ([]byte, unix.Stat_t, error) {
	d, name, err := OpenParent(abs)
	if err != nil {
		return nil, unix.Stat_t{}, err
	}
	defer d.Close()
	return d.ReadFile(name, max)
}

// WriteFileAt atomically writes an absolute path.
func WriteFileAt(abs string, data []byte, mode uint32, uid, gid int) error {
	d, name, err := OpenParent(abs)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.WriteFile(name, data, mode, uid, gid)
}

// RemoveAt unlinks an absolute path (missing is fine).
func RemoveAt(abs string) error {
	d, name, err := OpenParent(abs)
	if err != nil {
		if IsNotExist(err) {
			return nil
		}
		return err
	}
	defer d.Close()
	return d.Remove(name)
}

// RemoveAtSync unlinks an absolute path (missing is fine) and fsyncs its
// parent directory so the deletion survives a crash.
func RemoveAtSync(abs string) error {
	d, name, err := OpenParent(abs)
	if err != nil {
		if IsNotExist(err) {
			return nil
		}
		return err
	}
	defer d.Close()
	return d.RemoveSync(name)
}

// Exists reports whether abs exists (without following a final symlink).
func Exists(abs string) (bool, error) {
	d, name, err := OpenParent(abs)
	if err != nil {
		if IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	defer d.Close()
	if _, err := d.Lstat(name); err != nil {
		if IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// OpenFile opens a regular file beneath d for reading (no symlinks).
func (d *Dir) OpenFile(name string) (*os.File, unix.Stat_t, error) {
	var st unix.Stat_t
	if err := checkName(name); err != nil {
		return nil, st, err
	}
	fd, err := d.openat(name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, st, err
	}
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, st, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return nil, st, unsafe(d.join(name), "not a regular file")
	}
	return os.NewFile(uintptr(fd), d.join(name)), st, nil
}

// Readlink reads a symlink entry (it is never followed).
func (d *Dir) Readlink(name string) (string, error) {
	if err := checkName(name); err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(d.fd, name, buf)
	if err != nil {
		return "", wrap(d.join(name), err)
	}
	return string(buf[:n]), nil
}

// SetEntryOwnerMode applies owner/mode to a child file or directory via an
// O_NOFOLLOW descriptor.
func (d *Dir) SetEntryOwnerMode(name string, mode uint32, uid, gid int) error {
	if err := checkName(name); err != nil {
		return err
	}
	fd, err := d.openat(name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if uid >= 0 || gid >= 0 {
		if err := unix.Fchown(fd, uid, gid); err != nil {
			return wrap(d.join(name), err)
		}
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		return wrap(d.join(name), err)
	}
	return nil
}

// Symlink atomically points name at target (temp link + renameat).
func (d *Dir) Symlink(target, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	tmp := fmt.Sprintf(".%s.airctl-%d-%d", name, os.Getpid(), tmpSeq.Add(1))
	if err := unix.Symlinkat(target, d.fd, tmp); err != nil {
		return wrap(d.join(tmp), err)
	}
	if err := unix.Renameat(d.fd, tmp, d.fd, name); err != nil {
		_ = unix.Unlinkat(d.fd, tmp, 0)
		return wrap(d.join(name), err)
	}
	return unix.Fsync(d.fd)
}

// Stat is the result of an fstatat/fstat call. Callers outside sys use
// it with the Type* constants instead of importing x/sys/unix.
type Stat = unix.Stat_t

// File type bits of Stat.Mode.
const (
	TypeMask = unix.S_IFMT
	TypeDir  = unix.S_IFDIR
	TypeLink = unix.S_IFLNK
	TypeReg  = unix.S_IFREG
)

// Lchown sets the owner of a child entry without following a symlink.
func (d *Dir) Lchown(name string, uid, gid int) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := unix.Fchownat(d.fd, name, uid, gid, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return wrap(d.join(name), err)
	}
	return nil
}

// ReadCredential reads a credential systemd placed in dir (the unit's
// $CREDENTIALS_DIRECTORY): a regular file named name, read without
// following a symlink, of exactly size bytes. The caller clears the bytes.
func ReadCredential(dir, name string, size int) ([]byte, error) {
	d, err := OpenDir(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	fd, err := d.openat(name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), d.join(name))
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, unsafe(d.join(name), "credential is not a regular file")
	}
	buf := make([]byte, size+1)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		clear(buf)
		return nil, err
	}
	if n != size {
		clear(buf)
		return nil, fmt.Errorf("credential %s: %d bytes, want %d", name, n, size)
	}
	return buf[:size], nil
}

// CredentialExists reports whether systemd placed the credential name in
// dir (an lstat: a symlink counts, ReadCredential then refuses it).
func CredentialExists(dir, name string) (bool, error) {
	_, err := os.Lstat(path.Join(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// OpenRead opens a regular single-link file beneath d for streaming reads
// without following symlinks, returning the file, its size, and its mtime.
func (d *Dir) OpenRead(name string) (*os.File, int64, int64, error) {
	if err := checkName(name); err != nil {
		return nil, 0, 0, err
	}
	fd, err := d.openat(name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, 0, 0, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, 0, 0, wrap(d.join(name), err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, 0, 0, unsafe(d.join(name), "not a regular file")
	}
	return os.NewFile(uintptr(fd), d.join(name)), st.Size, st.Mtim.Sec, nil
}

// StatEntry returns size, mtime (Unix seconds), and isDir for a direct child
// without following symlinks.
func (d *Dir) StatEntry(name string) (size int64, mtime int64, isDir bool, err error) {
	st, err := d.Lstat(name)
	if err != nil {
		return 0, 0, false, err
	}
	typ := st.Mode & unix.S_IFMT
	if typ == unix.S_IFLNK {
		return 0, 0, false, unsafe(d.join(name), "symlink refused")
	}
	return st.Size, st.Mtim.Sec, typ == unix.S_IFDIR, nil
}

// RenameNoReplace atomically renames from to to only if to does not exist,
// then fsyncs the directory. Returns os.ErrExist when to already exists.
func (d *Dir) RenameNoReplace(from, to string) error {
	if err := checkName(from); err != nil {
		return err
	}
	if err := checkName(to); err != nil {
		return err
	}
	if err := unix.Renameat2(d.fd, from, d.fd, to, unix.RENAME_NOREPLACE); err != nil {
		return wrap(d.join(to), err)
	}
	return unix.Fsync(d.fd)
}

// StatfsAvailable returns available bytes for unprivileged callers on the
// filesystem containing abs.
func StatfsAvailable(abs string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(abs, &st); err != nil {
		return 0, wrap(abs, err)
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}
