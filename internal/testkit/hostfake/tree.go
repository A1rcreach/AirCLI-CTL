package hostfake

import (
	"context"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Tree is a fake spi.TreeScanner over Files plus symlinks. It records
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

func (t *Tree) entry(p string) (spi.Entry, bool) {
	if tg, ok := t.Links[p]; ok {
		return spi.Entry{Path: p, Type: spi.EntryLink, Mode: 0o777, LinkTarget: tg}, true
	}
	t.FS.mu.Lock()
	e, ok := t.FS.M[p]
	t.FS.mu.Unlock()
	if !ok {
		return spi.Entry{}, false
	}
	typ := spi.EntryFile
	if e.info.IsDir {
		typ = spi.EntryDir
	}
	return spi.Entry{Path: p, Type: typ, UID: e.info.UID, GID: e.info.GID, Mode: e.info.Mode & 0o7777}, true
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

func item(e spi.Entry, rel string) spi.TreeItem {
	return spi.TreeItem{Path: e.Path, Rel: rel, Name: path.Base(e.Path), UID: e.UID, GID: e.GID, Mode: e.Mode, IsDir: e.Type == spi.EntryDir}
}

// Items lists the entries below dir down to depth levels (NotFound when
// dir is absent).
func (t *Tree) Items(_ context.Context, dir string, depth int) ([]spi.TreeItem, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.entry(dir); !ok {
		return nil, fault.NotFound
	}
	if depth < 1 {
		depth = 1
	}
	var out []spi.TreeItem
	var list func(d, rel string, left int)
	list = func(d, rel string, left int) {
		for _, p := range t.children(d) {
			e, _ := t.entry(p)
			t.Visited[p]++
			r := path.Join(rel, path.Base(p))
			out = append(out, item(e, r))
			if e.Type == spi.EntryDir && left > 1 {
				list(p, r, left-1)
			}
		}
	}
	list(dir, "", depth)
	return out, nil
}

// Walk visits entries below dir within MaxDepth/MaxEntries.
func (t *Tree) Walk(ctx context.Context, dir string, l spi.ScanLimits, exclude []string, fn func(spi.Entry) error) (bool, error) {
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
			if e.Type != spi.EntryDir || skip {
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
func (t *Tree) Lstat(p string) (spi.Entry, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Visited[p]++
	e, ok := t.entry(p)
	if !ok {
		return e, nf(p)
	}
	return e, nil
}

// Watcher is a fake spi.TreeWatcher fed by tests through C.
type Watcher struct {
	C    chan spi.TreeEvent
	Fail error
}

// Watch returns C (or Fail).
func (w *Watcher) Watch(ctx context.Context, root string, depth int) (<-chan spi.TreeEvent, error) {
	if w.Fail != nil {
		return nil, w.Fail
	}
	return w.C, nil
}

var (
	_ spi.TreeScanner = (*Tree)(nil)
	_ spi.TreeWatcher = (*Watcher)(nil)
)
