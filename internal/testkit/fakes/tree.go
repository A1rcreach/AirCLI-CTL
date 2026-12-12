package fakes

import (
	"context"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Tree is a fake port.TreeScanner over Files plus symlinks. It records
// every path it was asked about; it has no way to open a file.
type Tree struct {
	FS    *Files
	mu    sync.Mutex
	Links map[string]string // symlink path → target (not resolved)
	// Visited counts Lstat/Walk visits per path.
	Visited map[string]int
}

// NewTree returns a scanner over fs.
func NewTree(fs *Files) *Tree {
	return &Tree{FS: fs, Links: map[string]string{}, Visited: map[string]int{}}
}

// Link adds a symlink.
func (t *Tree) Link(p, target string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Links[p] = target
}

func (t *Tree) entry(p string) (monitor.Entry, bool) {
	if tg, ok := t.Links[p]; ok {
		return monitor.Entry{Path: p, Type: monitor.TypeLink, Mode: 0o777, LinkTarget: tg}, true
	}
	t.FS.mu.Lock()
	e, ok := t.FS.M[p]
	t.FS.mu.Unlock()
	if !ok {
		return monitor.Entry{}, false
	}
	typ := monitor.TypeFile
	if e.info.IsDir {
		typ = monitor.TypeDir
	}
	return monitor.Entry{Path: p, Type: typ, UID: e.info.UID, GID: e.info.GID, Mode: e.info.Mode & 0o7777}, true
}

func (t *Tree) children(dir string) []string {
	set := map[string]bool{}
	t.FS.mu.Lock()
	for p := range t.FS.M {
		if p != dir && path.Dir(p) == dir {
			set[p] = true
		}
	}
	t.FS.mu.Unlock()
	for p := range t.Links {
		if path.Dir(p) == dir {
			set[p] = true
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func item(e monitor.Entry, kind string) monitor.Item {
	return monitor.Item{Path: e.Path, Kind: kind, Name: path.Base(e.Path), UID: e.UID, GID: e.GID, Mode: e.Mode, IsDir: e.Type == monitor.TypeDir}
}

// Items lists the root and its kind directories' children.
func (t *Tree) Items(_ context.Context, root string) ([]monitor.Item, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []monitor.Item
	for _, p := range t.children(root) {
		e, _ := t.entry(p)
		t.Visited[p]++
		out = append(out, item(e, ""))
		if e.Type == monitor.TypeDir && machine.ServiceKinds[path.Base(p)] {
			for _, k := range t.children(p) {
				ke, _ := t.entry(k)
				t.Visited[k]++
				out = append(out, item(ke, path.Base(p)))
			}
		}
	}
	return out, nil
}

// Walk visits entries below dir within MaxDepth/MaxEntries.
func (t *Tree) Walk(ctx context.Context, dir string, l port.ScanLimits, exclude []string, fn func(monitor.Entry) error) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	n, complete := 0, true
	var walk func(d string, depth int) error
	walk = func(d string, depth int) error {
		for _, p := range t.children(d) {
			if l.MaxEntries > 0 && n >= l.MaxEntries {
				complete = false
				return nil
			}
			n++
			e, _ := t.entry(p)
			t.Visited[p]++
			if err := fn(e); err != nil {
				return err
			}
			skip := false
			for _, x := range exclude {
				skip = skip || p == x || strings.HasPrefix(p, x+"/")
			}
			if e.Type != monitor.TypeDir || skip {
				continue
			}
			if l.MaxDepth > 0 && depth >= l.MaxDepth {
				complete = false
				continue
			}
			if err := walk(p, depth+1); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	err := walk(dir, 1)
	return complete && err == nil, err
}

// Lstat describes one path.
func (t *Tree) Lstat(p string) (monitor.Entry, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Visited[p]++
	e, ok := t.entry(p)
	if !ok {
		return e, nf(p)
	}
	return e, nil
}

// Watcher is a fake port.TreeWatcher fed by tests through C.
type Watcher struct {
	C    chan port.TreeEvent
	Fail error
}

// Watch returns C (or Fail).
func (w *Watcher) Watch(ctx context.Context, root string, depth int) (<-chan port.TreeEvent, error) {
	if w.Fail != nil {
		return nil, w.Fail
	}
	return w.C, nil
}

// Mounts is a fake port.ContainerMounts.
type Mounts struct{ M map[string][]string }

// Mounts returns M[container].
func (m *Mounts) Mounts(_ context.Context, c string) ([]string, error) { return m.M[c], nil }

var (
	_ port.TreeScanner     = (*Tree)(nil)
	_ port.TreeWatcher     = (*Watcher)(nil)
	_ port.ContainerMounts = (*Mounts)(nil)
)
