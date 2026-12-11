package port

import (
	"context"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
)

// Tree event operations.
const (
	TreeCreate   = "create"
	TreeDelete   = "delete"
	TreeMove     = "move"
	TreeAttrib   = "attrib"
	TreeOverflow = "overflow" // events were lost: rescan everything
)

// TreeEvent is one shallow change below the watched root.
type TreeEvent struct {
	Path string
	Op   string
}

// TreeWatcher watches a tree shallowly (depth ≤ 2: the root, its kind
// directories and their direct children). The channel closes with ctx.
type TreeWatcher interface {
	Watch(ctx context.Context, root string, depth int) (<-chan TreeEvent, error)
}

// ScanLimits bound a deep walk.
type ScanLimits struct {
	MaxDepth   int           // default 8
	MaxEntries int           // default 200000
	Budget     time.Duration // default 60s; beyond it the walk is incomplete
}

// TreeScanner reads a tree without following symlinks, crossing mounts
// or opening any file for reading. Read-only.
type TreeScanner interface {
	// Items lists the root's direct entries and the direct children of
	// its kind directories (unclassified).
	Items(ctx context.Context, root string) ([]monitor.Item, error)
	// Walk visits every entry below dir (dir excluded), not descending
	// into excluded directories; complete is false when a limit stopped it.
	Walk(ctx context.Context, dir string, l ScanLimits, exclude []string, fn func(monitor.Entry) error) (complete bool, err error)
	// Lstat describes one path (ErrNotFound when absent).
	Lstat(p string) (monitor.Entry, error)
}

// ContainerMounts reports the bind sources of a container.
type ContainerMounts interface {
	Mounts(ctx context.Context, container string) ([]string, error)
}
