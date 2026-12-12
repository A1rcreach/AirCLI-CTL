// Package treescan implements port.TreeScanner on the dirwalk primitive:
// lstat/readlink only, no symlink following, no mount crossing, no file
// content.
package treescan

import (
	"context"
	"errors"
	"path"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/dirwalk"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Scanner implements port.TreeScanner.
type Scanner struct{}

var _ port.TreeScanner = Scanner{}

func entry(e dirwalk.Entry) monitor.Entry {
	t := monitor.TypeOther
	switch e.Type {
	case dirwalk.Dir:
		t = monitor.TypeDir
	case dirwalk.File:
		t = monitor.TypeFile
	case dirwalk.Link:
		t = monitor.TypeLink
	}
	return monitor.Entry{Path: e.Path, Type: t, UID: e.UID, GID: e.GID, Mode: e.Mode, LinkTarget: e.Target}
}

func item(e dirwalk.Entry, kind string) monitor.Item {
	return monitor.Item{Path: e.Path, Kind: kind, Name: path.Base(e.Path), UID: e.UID, GID: e.GID, Mode: e.Mode, IsDir: e.Type == dirwalk.Dir}
}

// Items lists the root's entries and the children of its kind directories.
func (Scanner) Items(_ context.Context, root string) ([]monitor.Item, error) {
	top, err := dirwalk.List(root)
	if err != nil {
		return nil, err
	}
	var out []monitor.Item
	for _, e := range top {
		out = append(out, item(e, ""))
		if e.Type != dirwalk.Dir || !machine.ServiceKinds[path.Base(e.Path)] {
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
func (Scanner) Walk(ctx context.Context, dir string, l port.ScanLimits, exclude []string, fn func(monitor.Entry) error) (bool, error) {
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
func (Scanner) Lstat(p string) (monitor.Entry, error) {
	e, err := dirwalk.Lstat(p)
	if errors.Is(err, dirwalk.ErrNotExist) {
		return monitor.Entry{}, fault.NotFound
	}
	if err != nil {
		return monitor.Entry{}, err
	}
	return entry(e), nil
}
