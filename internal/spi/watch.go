package spi

import (
	"context"
	"time"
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

// TreeWatcher watches a tree shallowly (depth ≤ 3: the root and its
// entries down to depth levels; a service root's service level). The
// channel closes with ctx.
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
	// Items lists the entries below dir down to depth levels (1: its
	// direct entries), without descending into symlinks; ErrNotFound
	// when dir is absent.
	Items(ctx context.Context, dir string, depth int) ([]TreeItem, error)
	// Walk visits every entry below dir (dir excluded), not descending
	// into excluded directories; complete is false when a limit stopped it.
	Walk(ctx context.Context, dir string, l ScanLimits, exclude []string, fn func(Entry) error) (complete bool, err error)
	// Lstat describes one path (ErrNotFound when absent).
	Lstat(p string) (Entry, error)
}

// EntryType is the type of a tree entry.
type EntryType string

const (
	EntryDir   EntryType = "dir"
	EntryFile  EntryType = "file"
	EntryLink  EntryType = "link"
	EntryOther EntryType = "other"
)

// Entry is one path of a walk (lstat; a symlink is not followed).
type Entry struct {
	Path       string
	Type       EntryType
	UID, GID   uint32
	Mode       uint32 // permission bits (07777)
	LinkTarget string // symlinks only; never resolved
}

// TreeItem is one entry Items lists; Rel is its path below the listed
// directory ("a" for a direct entry, "a/b" one level down).
type TreeItem struct {
	Path     string
	Rel      string
	Name     string
	UID, GID uint32
	Mode     uint32
	IsDir    bool
}
