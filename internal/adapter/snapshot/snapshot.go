// Package snapshot implements port.Snapshots on the host filesystem: a
// manifest per snapshot plus content blobs, captured and restored fd by fd
// without following symlinks.
package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// metaOf stats p (never following it) and captures its content.
func capture(p string) (port.SnapshotEntry, []byte, error) {
	e := port.SnapshotEntry{Path: p}
	d, name, err := fsx.OpenParent(p)
	if err != nil {
		if fsx.IsNotExist(err) {
			e.Kind = port.SnapAbsent
			return e, nil, nil
		}
		return e, nil, err
	}
	defer d.Close()
	st, err := d.Lstat(name)
	if err != nil {
		if fsx.IsNotExist(err) {
			e.Kind = port.SnapAbsent
			return e, nil, nil
		}
		return e, nil, err
	}
	e.Mode, e.UID, e.GID = st.Mode&0o7777, st.Uid, st.Gid
	switch st.Mode & fsx.TypeMask {
	case fsx.TypeDir:
		e.Kind = port.SnapDir
		return e, nil, nil
	case fsx.TypeLink:
		e.Kind = port.SnapSymlink
		e.Target, err = d.Readlink(name)
		return e, nil, err
	case fsx.TypeReg:
		e.Kind = port.SnapFile
		b, _, err := d.ReadFile(name, 256<<20)
		if err != nil {
			return e, nil, err
		}
		e.SHA256 = sha256hex.Sum(b)
		return e, b, nil
	}
	return e, nil, fmt.Errorf("%s: unsupported file type %o", p, st.Mode&fsx.TypeMask)
}

// Snapshots stores manifests below dir (root 0700).
// Store keeps snapshots in Dir (root-only).
type Store struct{ Dir string }

var _ port.Snapshots = (*Store)(nil)

func (s *Store) dir(id string) string { return path.Join(s.Dir, id) }

var snapSeq atomic.Uint64

func (s *Store) newSnapshotID(now time.Time, version string) string {
	seq := snapSeq.Add(1)
	id := (ids.Random{Clock: clock.System{}}).New()
	if len(id) > 8 {
		id = id[len(id)-8:]
	}
	return fmt.Sprintf("%s-%06d-%s-%s", now.UTC().Format("20060102T150405Z"), seq, id, version)
}

// Take captures paths and units into a new snapshot using an immutable staging
// directory (.staging-<id>), fsyncing all files and directories before a single
// atomic Rename into <Dir>/<id>. Any failure cleans up the staging directory so
// Load("") never observes a partial snapshot.
func (s *Store) Take(version string, now time.Time, paths, dirs []string, units []port.UnitState) (*port.Manifest, error) {
	id := s.newSnapshotID(now, version)
	m := &port.Manifest{ID: id, CreatedAt: now.UTC(), Version: version, Units: units}
	root, err := ensure(s.Dir, 0o700)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	stageName := ".staging-" + id
	stageDir, _, err := root.EnsureDir(stageName, 0o700, os.Geteuid(), os.Getegid())
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		stageDir.Close()
		if !committed {
			_ = root.RemoveTree(stageName)
		}
	}()

	blobs, _, err := stageDir.EnsureDir("blobs", 0o700, os.Geteuid(), os.Getegid())
	if err != nil {
		return nil, err
	}
	defer blobs.Close()

	for _, p := range paths {
		e, data, err := capture(p)
		if err != nil {
			return nil, err
		}
		if e.Kind == port.SnapFile {
			if err := blobs.WriteFile(e.SHA256, data, 0o600, os.Geteuid(), os.Getegid()); err != nil {
				return nil, err
			}
		}
		m.Entries = append(m.Entries, e)
	}
	for _, p := range dirs {
		e, _, err := capture(p)
		if err != nil {
			return nil, err
		}
		if e.Kind == port.SnapDir {
			m.Entries = append(m.Entries, e)
		} else if e.Kind != port.SnapAbsent {
			return nil, fmt.Errorf("%s: expected a directory, found %s", p, e.Kind)
		}
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := stageDir.WriteFile("manifest.json", b, 0o600, os.Geteuid(), os.Getegid()); err != nil {
		return nil, err
	}
	blobs.Close()
	stageDir.Close()
	if err := root.Rename(stageName, id); err != nil {
		return nil, err
	}
	committed = true
	return m, nil
}

func ensure(abs string, mode uint32) (*fsx.Dir, error) {
	parent, name, err := fsx.OpenParent(abs)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	d, _, err := parent.EnsureDir(name, mode, os.Geteuid(), os.Getegid())
	return d, err
}

// List returns snapshot ids, oldest first.
func (s *Store) List() ([]string, error) {
	d, err := fsx.OpenDir(s.Dir)
	if err != nil {
		if fsx.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer d.Close()
	names, err := d.Names()
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, n := range names {
		if !strings.HasPrefix(n, ".") {
			ids = append(ids, n)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// Load reads a manifest; id "" selects the newest.
func (s *Store) Load(id string) (*port.Manifest, error) {
	if id == "" {
		ids, err := s.List()
		if err != nil {
			return nil, err
		}
		if len(ids) == 0 {
			return nil, errors.New("no installation snapshot to roll back to")
		}
		id = ids[len(ids)-1]
	}
	if strings.Contains(id, "/") || strings.HasPrefix(id, ".") {
		return nil, fmt.Errorf("invalid snapshot id %q", id)
	}
	b, _, err := fsx.ReadFileAt(path.Join(s.dir(id), "manifest.json"), 16<<20)
	if err != nil {
		return nil, err
	}
	var m port.Manifest
	if err := jsonstrict.Decode(b, &m); err != nil {
		return nil, fmt.Errorf("snapshot %s: %w", id, err)
	}
	return &m, nil
}

func (s *Store) blob(m *port.Manifest, sum string) ([]byte, error) {
	b, _, err := fsx.ReadFileAt(path.Join(s.dir(m.ID), "blobs", sum), 256<<20)
	if err != nil {
		return nil, err
	}
	if sha256hex.Sum(b) != sum {
		return nil, fmt.Errorf("snapshot %s: blob %s is corrupted", m.ID, sum)
	}
	return b, nil
}

// Retire marks a snapshot used (renamed to .used-<id>) so the next
// rollback goes one step further back.
func (s *Store) Retire(id string) error {
	d, err := fsx.OpenDir(s.Dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Rename(id, ".used-"+id)
}

// Restore puts one entry back exactly (content, mode, owner).
func (s *Store) Restore(m *port.Manifest, e port.SnapshotEntry) error {
	d, name, err := fsx.OpenParent(e.Path)
	if err != nil {
		if fsx.IsNotExist(err) && e.Kind == port.SnapAbsent {
			return nil
		}
		return err
	}
	defer d.Close()
	cur, curErr := d.Lstat(name)
	exists := curErr == nil
	isDir := exists && cur.Mode&fsx.TypeMask == fsx.TypeDir
	switch e.Kind {
	case port.SnapAbsent:
		// A path that did not exist at snapshot time must not be wiped on
		// rollback: install may have created a directory tree with live
		// data underneath. Leave directories in place; only remove a plain
		// file or symlink that install created in that slot.
		if !exists || isDir {
			return nil
		}
		return d.Remove(name)
	case port.SnapDir:
		if !exists {
			sub, _, err := d.EnsureDir(name, e.Mode, int(e.UID), int(e.GID))
			if err != nil {
				return err
			}
			return sub.Close()
		}
		if !isDir {
			return fmt.Errorf("%s: expected a directory", e.Path)
		}
		return d.SetEntryOwnerMode(name, e.Mode, int(e.UID), int(e.GID))
	case port.SnapSymlink:
		if isDir {
			return fmt.Errorf("%s: directory where a symlink was", e.Path)
		}
		if err := d.Symlink(e.Target, name); err != nil {
			return err
		}
		return d.Lchown(name, int(e.UID), int(e.GID))
	case port.SnapFile:
		if isDir {
			return fmt.Errorf("%s: directory where a file was", e.Path)
		}
		b, err := s.blob(m, e.SHA256)
		if err != nil {
			return err
		}
		return d.WriteFile(name, b, e.Mode, int(e.UID), int(e.GID))
	}
	return fmt.Errorf("%s: unknown entry kind %q", e.Path, e.Kind)
}
