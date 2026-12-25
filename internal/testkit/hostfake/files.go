package hostfake

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

type entry struct {
	data []byte
	info spi.FileInfo
}

// Files is an in-memory filesystem (no symlinks).
type Files struct {
	mu sync.Mutex
	M  map[string]*entry
	// Sealed lists paths AssertSealedChain accepts (default: everything).
	Unsealed map[string]bool
	ino      uint64 // the last file identity handed out (each write is a new version)
}

// version gives a written file a new identity, as an atomic replace does;
// the caller holds mu.
func (f *Files) version(i *spi.FileInfo) {
	f.ino++
	i.Ino, i.MtimeNs = f.ino, int64(f.ino)
}

// NewFiles creates a filesystem with "/" and the given directories.
func NewFiles(dirs ...string) *Files {
	f := &Files{M: map[string]*entry{"/": {info: spi.FileInfo{IsDir: true, Mode: 0o755}}}, Unsealed: map[string]bool{}}
	for _, d := range dirs {
		cur := "/"
		for _, c := range strings.Split(strings.Trim(d, "/"), "/") {
			cur = path.Join(cur, c)
			if _, ok := f.M[cur]; !ok {
				f.M[cur] = &entry{info: spi.FileInfo{IsDir: true, Mode: 0o755}}
			}
		}
	}
	return f
}

func (f *Files) parentOK(abs string) error {
	p, ok := f.M[path.Dir(abs)]
	if !ok || !p.info.IsDir {
		return &os.PathError{Op: "open", Path: path.Dir(abs), Err: os.ErrNotExist}
	}
	return nil
}

func notExist(p string) error { return &os.PathError{Op: "open", Path: p, Err: os.ErrNotExist} }

// ReadFile reads a file.
func (f *Files) ReadFile(abs string, max int64) ([]byte, spi.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[abs]
	if !ok || e.info.IsDir {
		return nil, spi.FileInfo{}, notExist(abs)
	}
	return append([]byte(nil), e.data...), e.info, nil
}

// Stat stats.
func (f *Files) ReadFileRange(abs string, offset, max int64) ([]byte, spi.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[abs]
	if !ok || e.info.IsDir {
		return nil, spi.FileInfo{}, notExist(abs)
	}
	if max <= 0 {
		return nil, e.info, &os.PathError{Op: "read", Path: abs, Err: os.ErrInvalid}
	}
	if offset >= int64(len(e.data)) {
		return []byte{}, e.info, nil
	}
	end := offset + max
	if end > int64(len(e.data)) {
		end = int64(len(e.data))
	}
	return append([]byte(nil), e.data[offset:end]...), e.info, nil
}

func (f *Files) AppendFile(abs string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[abs]
	if !ok || e.info.IsDir {
		return notExist(abs)
	}
	e.data = append(e.data, data...)
	e.info.Size = int64(len(e.data))
	f.version(&e.info)
	return nil
}

func (f *Files) Stat(abs string) (spi.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[abs]
	if !ok {
		return spi.FileInfo{}, notExist(abs)
	}
	return e.info, nil
}

// Lstat reports file metadata without following a final symlink (Files does
// not model symlinks, so this matches Stat while aligning callers with
// production os.Lstat semantics).
func (f *Files) Lstat(abs string) (spi.FileInfo, error) {
	return f.Stat(abs)
}

// WriteFile writes.
func (f *Files) WriteFile(abs string, data []byte, mode uint32, uid, gid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.parentOK(abs); err != nil {
		return err
	}
	e := &entry{data: append([]byte(nil), data...), info: spi.FileInfo{Mode: mode, UID: uint32(uid), GID: uint32(gid), Size: int64(len(data))}}
	f.version(&e.info)
	f.M[abs] = e
	return nil
}

func (f *Files) createExclLocked(abs string, data []byte, mode uint32, uid, gid int) (*entry, error) {
	if _, exists := f.M[abs]; exists {
		return nil, &os.PathError{Op: "create", Path: abs, Err: os.ErrExist}
	}
	if err := f.parentOK(abs); err != nil {
		return nil, err
	}
	e := &entry{data: append([]byte(nil), data...), info: spi.FileInfo{Mode: mode, UID: uint32(uid), GID: uint32(gid), Size: int64(len(data))}}
	f.version(&e.info)
	f.M[abs] = e
	return e, nil
}

// CreateExcl creates a file atomically, failing with os.ErrExist if abs already exists.
func (f *Files) CreateExcl(abs string, data []byte, mode uint32, uid, gid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err := f.createExclLocked(abs, data, mode, uid, gid)
	return err
}

type writer struct {
	f   *Files
	abs string
	buf bytes.Buffer
	e   *entry
}

func (w *writer) Write(b []byte) (int, error) { return w.buf.Write(b) }
func (w *writer) Close() error {
	w.f.mu.Lock()
	defer w.f.mu.Unlock()
	w.e.data = w.buf.Bytes()
	w.e.info.Size = int64(len(w.e.data))
	w.f.version(&w.e.info)
	return nil
}

// OpenCreate atomically creates and opens a new file for writing.
func (f *Files) OpenCreate(abs string, mode uint32, uid, gid int) (io.WriteCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, err := f.createExclLocked(abs, nil, mode, uid, gid)
	if err != nil {
		return nil, err
	}
	return &writer{f: f, abs: abs, e: e}, nil
}

// Rename renames a file or directory within the same parent directory,
// matching POSIX and internal/host/files semantics: refuses cross-directory
// renames, refuses overwriting a non-empty directory (ENOTEMPTY), and refuses
// file/directory type mismatches (ENOTDIR / EISDIR).
func (f *Files) Rename(from, to string) error {
	if path.Dir(from) != path.Dir(to) {
		return &fsx.UnsafeError{Path: to, Msg: "rename across directories"}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[from]
	if !ok {
		return notExist(from)
	}
	if from == to {
		return nil
	}
	if dst, hasDst := f.M[to]; hasDst {
		switch {
		case e.info.IsDir && !dst.info.IsDir:
			return &os.LinkError{Op: "rename", Old: from, New: to, Err: syscall.ENOTDIR}
		case !e.info.IsDir && dst.info.IsDir:
			return &os.LinkError{Op: "rename", Old: from, New: to, Err: syscall.EISDIR}
		case e.info.IsDir && dst.info.IsDir:
			dstPrefix := to + "/"
			for p := range f.M {
				if strings.HasPrefix(p, dstPrefix) {
					return &os.LinkError{Op: "rename", Old: from, New: to, Err: syscall.ENOTEMPTY}
				}
			}
		}
	}
	delete(f.M, from)
	f.M[to] = e
	if e.info.IsDir {
		prefix := from + "/"
		var moved []string
		for p := range f.M {
			if strings.HasPrefix(p, prefix) {
				moved = append(moved, p)
			}
		}
		for _, p := range moved {
			ce := f.M[p]
			delete(f.M, p)
			f.M[to+strings.TrimPrefix(p, from)] = ce
		}
	}
	return nil
}

// SetOwnerMode changes owner/mode.
func (f *Files) SetOwnerMode(abs string, mode uint32, uid, gid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[abs]
	if !ok {
		return notExist(abs)
	}
	e.info.Mode, e.info.UID, e.info.GID = mode, uint32(uid), uint32(gid)
	return nil
}

// Remove removes a file.
func (f *Files) Remove(abs string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.M, abs)
	return nil
}

func (f *Files) children(abs string) bool {
	for p := range f.M {
		if path.Dir(p) == abs && p != abs {
			return true
		}
	}
	return false
}

// List returns the entry names of a directory (sorted).
func (f *Files) List(abs string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for p := range f.M {
		if p != abs && path.Dir(p) == abs {
			out = append(out, path.Base(p))
		}
	}
	sort.Strings(out)
	return out, nil
}

// RemoveEmptyDir removes an empty directory.
func (f *Files) RemoveEmptyDir(abs string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.children(abs) {
		return fmt.Errorf("%s: directory not empty", abs)
	}
	delete(f.M, abs)
	return nil
}

// RemoveTree removes a tree.
func (f *Files) RemoveTree(abs string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for p := range f.M {
		if p == abs || strings.HasPrefix(p, abs+"/") {
			delete(f.M, p)
		}
	}
	return nil
}

// EnsureDir creates/fixes a directory.
func (f *Files) EnsureDir(abs string, mode uint32, uid, gid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.parentOK(abs); err != nil {
		return err
	}
	f.M[abs] = &entry{info: spi.FileInfo{IsDir: true, Mode: mode, UID: uint32(uid), GID: uint32(gid)}}
	return nil
}

// Exists reports existence.
func (f *Files) Exists(abs string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.M[abs]
	return ok, nil
}

type unsafeErr struct{ p string }

func (e *unsafeErr) Error() string        { return "unsafe path " + e.p }
func (e *unsafeErr) Is(target error) bool { return target == fault.SafetyCheck }

// AssertSealedChain fails for paths in Unsealed.
func (f *Files) AssertSealedChain(abs string) error {
	if f.Unsealed[abs] {
		return &unsafeErr{abs}
	}
	return nil
}

// AssertSealedTree fails for paths in Unsealed.
func (f *Files) AssertSealedTree(abs string) error { return f.AssertSealedChain(abs) }

func (f *Files) AssertSealedStableLink(abs string) error { return f.AssertSealedChain(abs) }

// Symlink records a link as a file whose content names the target.
func (f *Files) Symlink(target, link string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.parentOK(link); err != nil {
		return err
	}
	f.M[link] = &entry{data: []byte("symlink:" + target), info: spi.FileInfo{Mode: 0o777}}
	return nil
}

// Paths lists every file (not directory) path, sorted.
func (f *Files) Paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for p, e := range f.M {
		if !e.info.IsDir {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}
