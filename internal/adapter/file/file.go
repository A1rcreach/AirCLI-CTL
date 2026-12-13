// Package file implements port.Files over fsx, restricted to an allow-list
// of path prefixes so a bug in a use case cannot write elsewhere as root.
package file

import (
	"io"
	"path"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Root is the root-privileged file adapter.
type Root struct {
	// Allowed lists absolute directory prefixes that may be modified.
	Allowed []string
}

var _ port.Files = (*Root)(nil)

func (r *Root) check(abs string) error {
	if !strings.HasPrefix(abs, "/") || path.Clean(abs) != abs {
		return &fsx.UnsafeError{Path: abs, Msg: "not a normalized absolute path"}
	}
	for _, a := range r.Allowed {
		if validate.Within(a, abs) {
			return nil
		}
	}
	return &fsx.UnsafeError{Path: abs, Msg: "outside the locations airctl manages"}
}

func info(st fsx.Stat) port.FileInfo {
	return port.FileInfo{Mode: st.Mode & 0o7777, UID: st.Uid, GID: st.Gid, IsDir: st.Mode&fsx.TypeMask == fsx.TypeDir, Size: st.Size}
}

// ReadFile reads a regular file (any location; reads are not restricted).
func (r *Root) ReadFile(abs string, max int64) ([]byte, port.FileInfo, error) {
	b, st, err := fsx.ReadFileAt(abs, max)
	return b, info(st), err
}

// Stat lstat()s abs without following symlinks anywhere in the path.
func (r *Root) Stat(abs string) (port.FileInfo, error) {
	d, name, err := fsx.OpenParent(abs)
	if err != nil {
		return port.FileInfo{}, err
	}
	defer d.Close()
	st, err := d.Lstat(name)
	if err != nil {
		return port.FileInfo{}, err
	}
	if st.Mode&fsx.TypeMask == fsx.TypeLink {
		return port.FileInfo{}, &fsx.UnsafeError{Path: abs, Msg: "symlink"}
	}
	return info(st), nil
}

// WriteFile atomically replaces abs.
func (r *Root) WriteFile(abs string, data []byte, mode uint32, uid, gid int) error {
	if err := r.check(abs); err != nil {
		return err
	}
	return fsx.WriteFileAt(abs, data, mode, uid, gid)
}

// CreateExcl creates a new file.
func (r *Root) CreateExcl(abs string, data []byte, mode uint32, uid, gid int) error {
	if err := r.check(abs); err != nil {
		return err
	}
	d, name, err := fsx.OpenParent(abs)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.CreateExcl(name, data, mode, uid, gid)
}

// OpenCreate creates a new file for streaming writes.
func (r *Root) OpenCreate(abs string, mode uint32, uid, gid int) (io.WriteCloser, error) {
	if err := r.check(abs); err != nil {
		return nil, err
	}
	d, name, err := fsx.OpenParent(abs)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.OpenWriter(name, mode, uid, gid)
}

// Rename renames within one directory.
func (r *Root) Rename(from, to string) error {
	if err := r.check(from); err != nil {
		return err
	}
	if err := r.check(to); err != nil {
		return err
	}
	if path.Dir(from) != path.Dir(to) {
		return &fsx.UnsafeError{Path: to, Msg: "rename across directories"}
	}
	d, name, err := fsx.OpenParent(from)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Rename(name, path.Base(to))
}

// Remove unlinks a file (missing is fine).
func (r *Root) Remove(abs string) error {
	if err := r.check(abs); err != nil {
		return err
	}
	return fsx.RemoveAt(abs)
}

// RemoveEmptyDir removes a directory only if empty (missing is fine).
func (r *Root) RemoveEmptyDir(abs string) error {
	if err := r.check(abs); err != nil {
		return err
	}
	d, name, err := fsx.OpenParent(abs)
	if err != nil {
		if fsx.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer d.Close()
	return d.RemoveDir(name)
}

// RemoveTree removes a directory tree without following links.
func (r *Root) RemoveTree(abs string) error {
	if err := r.check(abs); err != nil {
		return err
	}
	d, name, err := fsx.OpenParent(abs)
	if err != nil {
		if fsx.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer d.Close()
	return d.RemoveTree(name)
}

// EnsureDir creates or fixes one directory level.
func (r *Root) EnsureDir(abs string, mode uint32, uid, gid int) error {
	if err := r.check(abs); err != nil {
		return err
	}
	d, name, err := fsx.OpenParent(abs)
	if err != nil {
		return err
	}
	defer d.Close()
	child, _, err := d.EnsureDir(name, mode, uid, gid)
	if err != nil {
		return err
	}
	return child.Close()
}

// Exists reports whether abs exists.
func (r *Root) Exists(abs string) (bool, error) { return fsx.Exists(abs) }

// List returns the entry names of a directory without following links.
func (r *Root) List(abs string) ([]string, error) {
	if err := r.check(abs); err != nil {
		return nil, err
	}
	d, err := fsx.OpenDir(abs)
	if err != nil {
		if fsx.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer d.Close()
	names, err := d.Names()
	sort.Strings(names)
	return names, err
}

// AssertSealedChain verifies only root controls abs.
func (r *Root) AssertSealedChain(abs string) error { return fsx.AssertSealedChain(abs) }

// Lstat reports one path without following it.
func (r *Root) Lstat(abs string) (machine.PathEntry, error) {
	e, err := fsx.Lstat(abs)
	return machine.PathEntry{UID: e.UID, Mode: e.Mode, Dir: e.Dir, Regular: e.Regular, Link: e.Link}, err
}

// AssertSealedTree verifies a whole tree is root-controlled.
func (r *Root) AssertSealedTree(abs string) error { return fsx.AssertSealedTree(abs) }

// SetOwnerMode changes owner and mode of an existing entry (via its fd).
func (r *Root) SetOwnerMode(abs string, mode uint32, uid, gid int) error {
	if err := r.check(abs); err != nil {
		return err
	}
	d, name, err := fsx.OpenParent(abs)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.SetEntryOwnerMode(name, mode, uid, gid)
}

// Symlink atomically points link at target.
func (r *Root) Symlink(target, link string) error {
	if err := r.check(link); err != nil {
		return err
	}
	d, name, err := fsx.OpenParent(link)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Symlink(target, name)
}
