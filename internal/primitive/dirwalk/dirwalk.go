// Package dirwalk is the read-only directory primitive of the monitor: it
// lists and walks trees with lstat/readlink only. Directories are opened
// one component at a time with openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS
// |RESOLVE_NO_XDEV), so a walk never follows a symlink, never leaves the
// starting directory and never crosses a mount; no regular file is ever
// opened.
package dirwalk

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"time"

	"golang.org/x/sys/unix"
)

// Entry types.
const (
	Dir   = 'd'
	File  = 'f'
	Link  = 'l'
	Other = 'o'
)

// Entry is one lstat result.
type Entry struct {
	Path     string
	Type     byte
	UID, GID uint32
	Mode     uint32 // 07777 bits
	Dev      uint64
	Target   string // symlinks: readlink, never resolved
}

// ErrNotExist reports a missing path.
var ErrNotExist = os.ErrNotExist

func entryOf(p string, st *unix.Stat_t) Entry {
	e := Entry{Path: p, UID: st.Uid, GID: st.Gid, Mode: st.Mode & 0o7777, Dev: uint64(st.Dev)}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		e.Type = Dir
	case unix.S_IFREG:
		e.Type = File
	case unix.S_IFLNK:
		e.Type = Link
	default:
		e.Type = Other
	}
	return e
}

// Lstat describes p without following a final symlink.
func Lstat(p string) (Entry, error) {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return Entry{}, ErrNotExist
		}
		return Entry{}, &os.PathError{Op: "lstat", Path: p, Err: err}
	}
	e := entryOf(p, &st)
	if e.Type == Link {
		e.Target, _ = os.Readlink(p)
	}
	return e, nil
}

func openDir(p string) (int, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: p, Err: err}
	}
	return fd, nil
}

func openSub(dirfd int, parent, name string) (int, error) {
	fd, err := unix.Openat2(dirfd, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return -1, &os.PathError{Op: "openat2", Path: path.Join(parent, name), Err: err}
	}
	return fd, nil
}

// children lists the entries of an open directory (lstat each).
func children(fd int, dir string) ([]Entry, error) {
	dup, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dup), dir)
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(names))
	for _, n := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue // vanished
		}
		e := entryOf(path.Join(dir, n), &st)
		if e.Type == Link {
			buf := make([]byte, 4096)
			if k, err := unix.Readlinkat(fd, n, buf); err == nil {
				e.Target = string(buf[:k])
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// List returns the direct entries of dir (dir itself must not be a
// symlink).
func List(dir string) ([]Entry, error) {
	fd, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	return children(fd, dir)
}

// Limits bound a walk.
type Limits struct {
	MaxDepth   int
	MaxEntries int
	// Stop ends the walk as incomplete once it is closed or receives (a
	// time budget is a timer's channel); nil never stops.
	Stop <-chan time.Time
}

// Walk visits every entry below dir. It does not descend into symlinks,
// other filesystems, directories skip accepts, or beyond the limits;
// complete reports whether nothing was left out because of a limit.
func Walk(ctx context.Context, dir string, l Limits, skip func(string) bool, fn func(Entry) error) (bool, error) {
	fd, err := openDir(dir)
	if err != nil {
		return false, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return false, err
	}
	w := &walker{ctx: ctx, l: l, skip: skip, fn: fn, dev: uint64(st.Dev), complete: true}
	err = w.dir(fd, dir, 1)
	if err == nil && len(w.errs) > 0 {
		err = errors.Join(w.errs...)
	}
	return w.complete && err == nil, err
}

type walker struct {
	ctx      context.Context
	l        Limits
	skip     func(string) bool
	fn       func(Entry) error
	dev      uint64
	n        int
	complete bool
	halted   bool
	errs     []error
}

// stopped reports whether the stop signal fired (it stays fired).
func (w *walker) stopped() bool {
	if w.halted {
		return true
	}
	select {
	case <-w.l.Stop:
		w.halted = true
	default:
	}
	return w.halted
}

// dir walks an open directory and closes it.
func (w *walker) dir(fd int, p string, depth int) error {
	defer unix.Close(fd)
	es, err := children(fd, p)
	if err != nil {
		w.complete = false
		w.errs = append(w.errs, fmt.Errorf("read dir %s: %w", p, err))
		return nil
	}
	for _, e := range es {
		if err := w.ctx.Err(); err != nil {
			return err
		}
		if (w.l.MaxEntries > 0 && w.n >= w.l.MaxEntries) || w.stopped() {
			w.complete = false
			return nil
		}
		w.n++
		if err := w.fn(e); err != nil {
			return err
		}
		if e.Type != Dir || e.Dev != w.dev || (w.skip != nil && w.skip(e.Path)) {
			continue
		}
		if w.l.MaxDepth > 0 && depth >= w.l.MaxDepth {
			w.complete = false
			continue
		}
		sub, err := openSub(fd, p, path.Base(e.Path))
		if err != nil {
			w.complete = false
			// Directory replaced by a symlink / vanished between lstat and
			// openat2 is a normal race under RESOLVE_NO_SYMLINKS — mark
			// incomplete but do not report as a walk failure.
			if !isBenignWalkRace(err) {
				w.errs = append(w.errs, fmt.Errorf("open subdir %s: %w", e.Path, err))
			}
			continue
		}
		if err := w.dir(sub, e.Path, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// isBenignWalkRace reports concurrent tree mutations that openSub is expected
// to refuse (symlink swap, vanish, type change) under RESOLVE_NO_SYMLINKS.
func isBenignWalkRace(err error) bool {
	var pe *os.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) ||
		errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EXDEV) ||
		errors.Is(err, os.ErrNotExist)
}
