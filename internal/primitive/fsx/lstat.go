package fsx

import (
	"os"

	"golang.org/x/sys/unix"
)

// Entry is one path as lstat sees it.
type Entry struct {
	UID, Mode    uint32 // Mode: permission bits
	Dir, Regular bool
	Link         string // a symlink's target, "" otherwise
}

// Lstat reports a path without following it.
func Lstat(p string) (Entry, error) {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		return Entry{}, &os.PathError{Op: "lstat", Path: p, Err: err}
	}
	e := Entry{UID: st.Uid, Mode: st.Mode & 0o7777, Dir: st.Mode&unix.S_IFMT == unix.S_IFDIR, Regular: st.Mode&unix.S_IFMT == unix.S_IFREG}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		t, err := os.Readlink(p)
		if err != nil {
			return Entry{}, err
		}
		e.Link = t
	}
	return e, nil
}
