package fakes

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

type entry struct {
	data []byte
	info port.FileInfo
}

// Files is an in-memory filesystem (no symlinks).
type Files struct {
	mu sync.Mutex
	M  map[string]*entry
	// Sealed lists paths AssertSealedChain accepts (default: everything).
	Unsealed map[string]bool
}

// NewFiles creates a filesystem with "/" and the given directories.
func NewFiles(dirs ...string) *Files {
	f := &Files{M: map[string]*entry{"/": {info: port.FileInfo{IsDir: true, Mode: 0o755}}}, Unsealed: map[string]bool{}}
	for _, d := range dirs {
		cur := "/"
		for _, c := range strings.Split(strings.Trim(d, "/"), "/") {
			cur = path.Join(cur, c)
			if _, ok := f.M[cur]; !ok {
				f.M[cur] = &entry{info: port.FileInfo{IsDir: true, Mode: 0o755}}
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
func (f *Files) ReadFile(abs string, max int64) ([]byte, port.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[abs]
	if !ok || e.info.IsDir {
		return nil, port.FileInfo{}, notExist(abs)
	}
	return append([]byte(nil), e.data...), e.info, nil
}

// Stat stats.
func (f *Files) Stat(abs string) (port.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[abs]
	if !ok {
		return port.FileInfo{}, notExist(abs)
	}
	return e.info, nil
}

// WriteFile writes.
func (f *Files) WriteFile(abs string, data []byte, mode uint32, uid, gid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.parentOK(abs); err != nil {
		return err
	}
	f.M[abs] = &entry{data: append([]byte(nil), data...), info: port.FileInfo{Mode: mode, UID: uint32(uid), GID: uint32(gid), Size: int64(len(data))}}
	return nil
}

// CreateExcl creates.
func (f *Files) CreateExcl(abs string, data []byte, mode uint32, uid, gid int) error {
	f.mu.Lock()
	_, exists := f.M[abs]
	f.mu.Unlock()
	if exists {
		return &os.PathError{Op: "create", Path: abs, Err: os.ErrExist}
	}
	return f.WriteFile(abs, data, mode, uid, gid)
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
	return nil
}

// OpenCreate opens a new file for writing.
func (f *Files) OpenCreate(abs string, mode uint32, uid, gid int) (io.WriteCloser, error) {
	if err := f.CreateExcl(abs, nil, mode, uid, gid); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return &writer{f: f, abs: abs, e: f.M[abs]}, nil
}

// Rename renames.
func (f *Files) Rename(from, to string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[from]
	if !ok {
		return notExist(from)
	}
	delete(f.M, from)
	f.M[to] = e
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
	f.M[abs] = &entry{info: port.FileInfo{IsDir: true, Mode: mode, UID: uint32(uid), GID: uint32(gid)}}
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
func (e *unsafeErr) Is(target error) bool { return target == fault.Unsafe }

// AssertSealedChain fails for paths in Unsealed.
func (f *Files) AssertSealedChain(abs string) error {
	if f.Unsealed[abs] {
		return &unsafeErr{abs}
	}
	return nil
}

// Lstat reports an entry; a symlink is the file Symlink wrote.
func (f *Files) Lstat(abs string) (machine.PathEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[abs]
	if !ok {
		return machine.PathEntry{}, notExist(abs)
	}
	if t, ok := strings.CutPrefix(string(e.data), "symlink:"); ok && !e.info.IsDir {
		return machine.PathEntry{UID: e.info.UID, Mode: e.info.Mode, Link: t}, nil
	}
	return machine.PathEntry{UID: e.info.UID, Mode: e.info.Mode, Dir: e.info.IsDir, Regular: !e.info.IsDir}, nil
}

// AssertSealedTree fails for paths in Unsealed.
func (f *Files) AssertSealedTree(abs string) error { return f.AssertSealedChain(abs) }

// Symlink records a link as a file whose content names the target.
func (f *Files) Symlink(target, link string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.parentOK(link); err != nil {
		return err
	}
	f.M[link] = &entry{data: []byte("symlink:" + target), info: port.FileInfo{Mode: 0o777}}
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
