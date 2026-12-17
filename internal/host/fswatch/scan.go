// Package fswatch implements spi.TreeScanner on the dirwalk primitive:
// lstat/readlink only, no symlink following, no mount crossing, no file
// content.
package fswatch

import (
	"context"
	"errors"
	"path"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/dirwalk"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Scanner implements spi.TreeScanner.
type Scanner struct{}

var _ spi.TreeScanner = Scanner{}

func entry(e dirwalk.Entry) spi.Entry {
	t := spi.EntryOther
	switch e.Type {
	case dirwalk.Dir:
		t = spi.EntryDir
	case dirwalk.File:
		t = spi.EntryFile
	case dirwalk.Link:
		t = spi.EntryLink
	}
	return spi.Entry{Path: e.Path, Type: t, UID: e.UID, GID: e.GID, Mode: e.Mode, LinkTarget: e.Target}
}

func item(e dirwalk.Entry, rel string) spi.TreeItem {
	return spi.TreeItem{Path: e.Path, Rel: rel, Name: path.Base(e.Path), UID: e.UID, GID: e.GID, Mode: e.Mode, IsDir: e.Type == dirwalk.Dir}
}

// Items lists the entries below dir down to depth levels (directories
// only are descended; a symlink is an entry, never followed).
func (Scanner) Items(ctx context.Context, dir string, depth int) ([]spi.TreeItem, error) {
	if _, err := dirwalk.Lstat(dir); errors.Is(err, dirwalk.ErrNotExist) {
		return nil, fault.NotFound
	}
	var out []spi.TreeItem
	var list func(d, rel string, left int) error
	list = func(d, rel string, left int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		es, err := dirwalk.List(d)
		if err != nil {
			if rel == "" {
				return err
			}
			return nil // a deeper directory gone or unreadable: its entry stays
		}
		for _, e := range es {
			r := path.Join(rel, path.Base(e.Path))
			out = append(out, item(e, r))
			if e.Type == dirwalk.Dir && left > 1 {
				if err := list(e.Path, r, left-1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if depth < 1 {
		depth = 1
	}
	return out, list(dir, "", depth)
}

// Walk visits entries below dir within the limits.
func (Scanner) Walk(ctx context.Context, dir string, l spi.ScanLimits, exclude []string, fn func(spi.Entry) error) (bool, error) {
	lim := dirwalk.Limits{MaxDepth: l.MaxDepth, MaxEntries: l.MaxEntries}
	if l.Budget > 0 {
		t := time.NewTimer(l.Budget)
		defer t.Stop()
		lim.Stop = t.C
	}
	skip := func(p string) bool {
		for _, x := range exclude {
			if validate.Within(x, p) {
				return true
			}
		}
		return false
	}
	return dirwalk.Walk(ctx, dir, lim, skip, func(e dirwalk.Entry) error { return fn(entry(e)) })
}

// Lstat describes one path.
func (Scanner) Lstat(p string) (spi.Entry, error) {
	e, err := dirwalk.Lstat(p)
	if errors.Is(err, dirwalk.ErrNotExist) {
		return spi.Entry{}, fault.NotFound
	}
	if err != nil {
		return spi.Entry{}, err
	}
	return entry(e), nil
}
