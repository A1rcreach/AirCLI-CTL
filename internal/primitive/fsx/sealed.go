package fsx

import (
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

// AssertSealedChain verifies that only root can change what abs refers to:
// every component is reached without symlinks, every ancestor directory is
// owned by root and, if group/other-writable, sticky; the final entry is
// owned by root and not group/other-writable.
func AssertSealedChain(abs string) error {
	if !strings.HasPrefix(abs, "/") || path.Clean(abs) != abs {
		return unsafe(abs, "not a normalized absolute path")
	}
	cur, err := OpenDir("/")
	if err != nil {
		return err
	}
	defer func() { cur.Close() }()
	if err := checkAncestor("/", cur); err != nil {
		return err
	}
	parts := strings.Split(strings.TrimPrefix(abs, "/"), "/")
	sofar := "/"
	for i, c := range parts {
		if c == "" {
			continue
		}
		sofar = path.Join(sofar, c)
		st, err := cur.Lstat(c)
		if err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return unsafe(sofar, "symlink")
		}
		last := i == len(parts)-1
		if last {
			if st.Uid != 0 {
				return unsafe(sofar, "not owned by root (uid %d)", st.Uid)
			}
			if st.Mode&0o022 != 0 {
				return unsafe(sofar, "group/other writable (mode %o)", st.Mode&0o7777)
			}
			return nil
		}
		next, err := cur.OpenDir(c)
		if err != nil {
			return err
		}
		cur.Close()
		cur = next
		if err := checkAncestor(sofar, cur); err != nil {
			return err
		}
	}
	return nil
}

func checkAncestor(p string, d *Dir) error {
	st, err := d.Stat()
	if err != nil {
		return err
	}
	if st.Uid != 0 {
		return unsafe(p, "ancestor not owned by root (uid %d)", st.Uid)
	}
	if st.Mode&0o022 != 0 && st.Mode&unix.S_ISVTX == 0 {
		return unsafe(p, "ancestor writable by group/other without sticky bit (mode %o)", st.Mode&0o7777)
	}
	return nil
}

// AssertSealedTree verifies that abs (a file or a directory tree) is owned by
// root, contains no symlinks, no group/other-writable entries and no
// setuid/setgid files. Used for binaries and directories of services that
// run under an approved non-default identity (M2).
func AssertSealedTree(abs string) error {
	if err := AssertSealedChain(abs); err != nil {
		return err
	}
	parent, name, err := OpenParent(abs)
	if err != nil {
		return err
	}
	defer parent.Close()
	return sealedEntry(parent, name, abs, 0)
}

func sealedEntry(d *Dir, name, p string, depth int) error {
	if depth > 32 {
		return unsafe(p, "tree too deep")
	}
	st, err := d.Lstat(name)
	if err != nil {
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		return unsafe(p, "symlink")
	case unix.S_IFREG, unix.S_IFDIR:
	default:
		return unsafe(p, "special file")
	}
	if st.Uid != 0 {
		return unsafe(p, "not owned by root (uid %d)", st.Uid)
	}
	if st.Mode&0o022 != 0 {
		return unsafe(p, "group/other writable (mode %o)", st.Mode&0o7777)
	}
	if st.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 && st.Mode&unix.S_IFMT == unix.S_IFREG {
		return unsafe(p, "setuid/setgid file")
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil
	}
	child, err := d.OpenDir(name)
	if err != nil {
		return err
	}
	defer child.Close()
	names, err := child.Names()
	if err != nil {
		return err
	}
	for _, n := range names {
		if err := sealedEntry(child, n, path.Join(p, n), depth+1); err != nil {
			return err
		}
	}
	return nil
}


// AssertSealedStableLink verifies a whitelist symlink used as a stable
// program entry (for example /usr/local/bin/airctl). Only abs itself may be
// a symlink and must be root-owned. Every ancestor of abs, and the resolved
// target plus its ancestors, must be sealed (root-owned directories; the
// target a regular file not group/other-writable). Further symlinks are
// refused. Callers decide which paths may use this check.
func AssertSealedStableLink(abs string) error {
	if !strings.HasPrefix(abs, "/") || path.Clean(abs) != abs {
		return unsafe(abs, "not a normalized absolute path")
	}
	if err := assertAncestorsSealed(path.Dir(abs)); err != nil {
		return err
	}
	parent, name, err := OpenParent(abs)
	if err != nil {
		return err
	}
	defer parent.Close()
	st, err := parent.Lstat(name)
	if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFLNK {
		return unsafe(abs, "not a symlink")
	}
	if st.Uid != 0 {
		return unsafe(abs, "symlink not owned by root (uid %d)", st.Uid)
	}
	target, err := parent.Readlink(name)
	if err != nil {
		return err
	}
	if !path.IsAbs(target) {
		target = path.Join(path.Dir(abs), target)
	}
	return AssertSealedChain(path.Clean(target))
}

// assertAncestorsSealed checks every directory from / through abs is a
// sealed directory with no symlinks on the path. abs must name a directory.
func assertAncestorsSealed(abs string) error {
	if !strings.HasPrefix(abs, "/") || path.Clean(abs) != abs {
		return unsafe(abs, "not a normalized absolute path")
	}
	cur, err := OpenDir("/")
	if err != nil {
		return err
	}
	defer func() { cur.Close() }()
	if err := checkAncestor("/", cur); err != nil {
		return err
	}
	if abs == "/" {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(abs, "/"), "/")
	sofar := "/"
	for _, c := range parts {
		if c == "" {
			continue
		}
		sofar = path.Join(sofar, c)
		st, err := cur.Lstat(c)
		if err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return unsafe(sofar, "symlink")
		}
		next, err := cur.OpenDir(c)
		if err != nil {
			return err
		}
		cur.Close()
		cur = next
		if err := checkAncestor(sofar, cur); err != nil {
			return err
		}
	}
	return nil
}
