// Package treewatch implements port.TreeWatcher over inotify: a shallow
// watch set (the root and directories up to a depth), re-armed as
// directories appear, are renamed or vanish.
package treewatch

import (
	"context"
	"errors"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/dirwalk"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/inotify"
)

// Watcher implements port.TreeWatcher.
type Watcher struct{}

var _ port.TreeWatcher = Watcher{}

type state struct {
	in    *inotify.Inotify
	root  string
	depth int
	wds   map[int]string
	out   chan port.TreeEvent
	ctx   context.Context
}

// Watch starts watching root to depth (root = 0). Events stop and the
// channel closes when ctx ends. A watch-limit shortage is reported as an
// overflow event (the consumer rescans everything).
func (Watcher) Watch(ctx context.Context, root string, depth int) (<-chan port.TreeEvent, error) {
	in, err := inotify.New()
	if err != nil {
		return nil, err
	}
	s := &state{in: in, root: path.Clean(root), depth: depth, wds: map[int]string{}, out: make(chan port.TreeEvent, 256), ctx: ctx}
	if err := s.arm(s.root); err != nil && !errors.Is(err, inotify.ErrNoSpace) {
		in.Close()
		return nil, err
	}
	go func() { <-ctx.Done(); in.Close() }()
	go s.loop()
	return s.out, nil
}

func (s *state) level(p string) int {
	if p == s.root {
		return 0
	}
	return strings.Count(strings.TrimPrefix(p, s.root+"/"), "/") + 1
}

// arm watches dir and, below the depth, its subdirectories.
func (s *state) arm(dir string) error {
	wd, err := s.in.Add(dir, inotify.Shallow)
	if err != nil {
		if errors.Is(err, inotify.ErrNoSpace) {
			s.send(port.TreeEvent{Path: dir, Op: port.TreeOverflow})
		}
		return err
	}
	s.wds[wd] = dir
	if s.level(dir) >= s.depth {
		return nil
	}
	es, err := dirwalk.List(dir)
	if err != nil {
		return nil
	}
	for _, e := range es {
		if e.Type == dirwalk.Dir {
			if err := s.arm(e.Path); errors.Is(err, inotify.ErrNoSpace) {
				return err
			}
		}
	}
	return nil
}

func (s *state) send(e port.TreeEvent) {
	select {
	case s.out <- e:
	case <-s.ctx.Done():
	default:
		// consumer is behind: degrade to a full rescan
		select {
		case s.out <- port.TreeEvent{Path: s.root, Op: port.TreeOverflow}:
		default:
		}
	}
}

func (s *state) loop() {
	defer close(s.out)
	for {
		evs, err := s.in.Read()
		if err != nil {
			return
		}
		for _, ev := range evs {
			s.handle(ev)
		}
	}
}

func (s *state) handle(ev inotify.Event) {
	if ev.Mask&inotify.Overflow != 0 {
		s.send(port.TreeEvent{Path: s.root, Op: port.TreeOverflow})
		return
	}
	dir, ok := s.wds[ev.WD]
	if !ok {
		return
	}
	if ev.Mask&inotify.Ignored != 0 {
		delete(s.wds, ev.WD)
		return
	}
	p := dir
	if ev.Name != "" {
		p = path.Join(dir, ev.Name)
	}
	var op string
	switch {
	case ev.Mask&(inotify.Create) != 0:
		op = port.TreeCreate
	case ev.Mask&(inotify.Delete|inotify.DeleteSelf) != 0:
		op = port.TreeDelete
	case ev.Mask&(inotify.MovedFrom|inotify.MovedTo|inotify.MoveSelf) != 0:
		op = port.TreeMove
	case ev.Mask&inotify.Attrib != 0:
		op = port.TreeAttrib
	default:
		return
	}
	if ev.Mask&inotify.IsDir != 0 && ev.Mask&(inotify.Create|inotify.MovedTo) != 0 && s.level(p) <= s.depth {
		_ = s.arm(p)
	}
	if ev.Mask&inotify.MoveSelf != 0 && dir != s.root {
		// a watched directory was renamed: its old path is stale
		delete(s.wds, ev.WD)
	}
	s.send(port.TreeEvent{Path: p, Op: op})
}
