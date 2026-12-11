package port

import "time"

// Snapshot entry kinds.
const (
	SnapAbsent  = "absent"
	SnapFile    = "file"
	SnapDir     = "dir"
	SnapSymlink = "symlink"
)

// SnapshotEntry is the pre-install state of one path.
type SnapshotEntry struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Mode   uint32 `json:"mode,omitempty"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Target string `json:"target,omitempty"` // symlink
	SHA256 string `json:"sha256,omitempty"` // file; content kept by the store
}

// UnitState is the pre-install state of a unit airctl replaces.
type UnitState struct {
	Unit    string `json:"unit"`
	Enabled bool   `json:"enabled"`
	Active  bool   `json:"active"`
}

// Manifest describes one release snapshot.
type Manifest struct {
	ID        string          `json:"id"`
	CreatedAt time.Time       `json:"created_at"`
	Version   string          `json:"version"` // airctl release being installed
	Entries   []SnapshotEntry `json:"entries"`
	Units     []UnitState     `json:"units"`
}

// Snapshots captures and restores host paths byte for byte (owners,
// modes, symlinks, absence) for install rollback.
type Snapshots interface {
	Take(version string, now time.Time, files, dirs []string, units []UnitState) (*Manifest, error)
	// Load returns snapshot id ("" = the newest).
	Load(id string) (*Manifest, error)
	Restore(m *Manifest, e SnapshotEntry) error
	// Retire marks a snapshot used (it is no longer the newest).
	Retire(id string) error
	List() ([]string, error)
}
