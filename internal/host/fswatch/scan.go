// Package fswatch implements spi.TreeScanner on the dirwalk primitive:
// lstat/readlink only, no symlink following, no mount crossing, no file
// content.
package fswatch

import (
	"context"
	"errors"
	"path"
	"slices"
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

func item(e dirwalk.Entry, parent string) spi.TreeItem {
	return spi.TreeItem{Path: e.Path, Parent: parent, Name: path.Base(e.Path), UID: e.UID, GID: e.GID, Mode: e.Mode, IsDir: e.Type == dirwalk.Dir}
}

// Items lists the root's entries and the children of its directories
// named in expand.
func (Scanner) Items(_ context.Context, root string, expand []string) ([]spi.TreeItem, error) {
	top, err := dirwalk.List(root)
	if err != nil {
		return nil, err
	}
	var out []spi.TreeItem
	for _, e := range top {
		out = append(out, item(e, ""))
		if e.Type != dirwalk.Dir || !slices.Contains(expand, path.Base(e.Path)) {
			continue
		}
		kids, err := dirwalk.List(e.Path)
		if err != nil {
			continue
		}
		for _, k := range kids {
			out = append(out, item(k, path.Base(e.Path)))
		}
	}
	return out, nil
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
