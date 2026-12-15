// Package trustpath holds a program to the trust rule of what root-owned
// configuration names for a service to run: the whole chain from / down
// to it is root's and writable by root only (the control service's gateway
// program, gateway.program).
package trustpath

import (
	"fmt"
	"path"
	"strings"
)

// PathEntry is one path as lstat sees it (a symlink is not followed).
type PathEntry struct {
	UID     uint32
	Mode    uint32 // permission bits
	Dir     bool
	Regular bool
	Link    string // a symlink's target, "" otherwise
}

// maxLinks bounds symlink resolution.
const maxLinks = 40

// Check holds a program to the trust rule: every
// directory from / down to it and the program itself are owned by root
// and writable by neither group nor others; a symlink on the way (owned by
// root) is resolved and the path it leads to is held to the same rule, so
// is the final target, which must be a regular file.
func Check(abs string, lstat func(p string) (PathEntry, error)) error {
	if !strings.HasPrefix(abs, "/") || path.Clean(abs) != abs {
		return fmt.Errorf("%s: not a normalized absolute path", abs)
	}
	trusted := func(p string, e PathEntry) error {
		if e.UID != 0 || e.Mode&0o022 != 0 {
			return fmt.Errorf("%s must be owned by root and not group/other writable (owner %d, mode %o)", p, e.UID, e.Mode)
		}
		return nil
	}
	root, err := lstat("/")
	if err != nil {
		return err
	}
	if err := trusted("/", root); err != nil {
		return err
	}
	cur := abs
	for hops := 0; ; {
		parts := strings.Split(strings.TrimPrefix(cur, "/"), "/")
		sofar := "/"
		resolved := false
		for i, c := range parts {
			sofar = path.Join(sofar, c)
			e, err := lstat(sofar)
			if err != nil {
				return err
			}
			if e.Link != "" {
				if e.UID != 0 {
					return fmt.Errorf("%s: symlink not owned by root (owner %d)", sofar, e.UID)
				}
				if hops++; hops > maxLinks {
					return fmt.Errorf("%s: too many symlinks", abs)
				}
				target := e.Link
				if !path.IsAbs(target) {
					target = path.Join(path.Dir(sofar), target)
				}
				cur = path.Clean(path.Join(append([]string{target}, parts[i+1:]...)...))
				resolved = true
				break
			}
			if err := trusted(sofar, e); err != nil {
				return err
			}
			if i == len(parts)-1 {
				if !e.Regular {
					return fmt.Errorf("%s is not a regular file", sofar)
				}
				return nil
			}
			if !e.Dir {
				return fmt.Errorf("%s is not a directory", sofar)
			}
		}
		if !resolved {
			return nil
		}
	}
}
