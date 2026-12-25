// Package filesystem implements port.BlobStore over an explicit local or
// mounted directory using fsx openat2 descriptors (no symlink following, no
// path traversal, atomic create-only commits).
package filesystem

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"path"
	"strings"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

const partPrefix = ".acbk-part-"

// Store is an fsx-backed local directory BlobStore.
type Store struct {
	root string
	ids  ids.IDs
}

var _ port.BlobStore = (*Store)(nil)

// Open constructs a filesystem BlobStore rooted at cfg.Path.
func Open(cfg dbackup.FilesystemConfig, idGen ids.IDs) (*Store, error) {
	clean := path.Clean(cfg.Path)
	if !strings.HasPrefix(clean, "/") || clean == "/" {
		return nil, fmt.Errorf("%w: invalid filesystem root %q", port.ErrBlobPermanent, cfg.Path)
	}
	d, err := fsx.OpenDir(clean)
	if err != nil {
		return nil, fmt.Errorf("%w: open root %s: %v", port.ErrBlobPermanent, clean, err)
	}
	_ = d.Close()
	return &Store{root: clean, ids: idGen}, nil
}

func splitKey(key string) ([]string, string, error) {
	if key == "" || strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") || strings.Contains(key, "\x00") {
		return nil, "", fmt.Errorf("%w: invalid object key %q", port.ErrBlobPermanent, key)
	}
	parts := strings.Split(key, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return nil, "", fmt.Errorf("%w: unsafe key segment %q", port.ErrBlobPermanent, seg)
		}
	}
	return parts[:len(parts)-1], parts[len(parts)-1], nil
}

func (s *Store) openParent(dirs []string, create bool) (*fsx.Dir, error) {
	cur, err := fsx.OpenDir(s.root)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
	}
	for _, seg := range dirs {
		var next *fsx.Dir
		if create {
			next, _, err = cur.EnsureDir(seg, 0o700, -1, -1)
		} else {
			next, err = cur.OpenDir(seg)
		}
		_ = cur.Close()
		if err != nil {
			if fsx.IsNotExist(err) {
				return nil, os.ErrNotExist
			}
			return nil, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
		}
		cur = next
	}
	return cur, nil
}

func (s *Store) PutStream(ctx context.Context, key string, r io.Reader, opts port.PutOptions) (port.ObjectMeta, error) {
	if err := ctx.Err(); err != nil {
		return port.ObjectMeta{}, err
	}
	dirs, base, err := splitKey(key)
	if err != nil {
		return port.ObjectMeta{}, err
	}
	dir, err := s.openParent(dirs, true)
	if err != nil {
		return port.ObjectMeta{}, err
	}
	defer dir.Close()

	tmpName := partPrefix + s.ids.Token()[:16]
	f, err := dir.OpenCreateExcl(tmpName, 0o600)
	if err != nil {
		return port.ObjectMeta{}, fmt.Errorf("%w: create temp: %v", port.ErrBlobTransient, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = dir.Remove(tmpName)
		}
	}()

	n, err := io.Copy(f, r)
	if err != nil {
		return port.ObjectMeta{}, fmt.Errorf("%w: write stream: %v", port.ErrBlobTransient, err)
	}
	if err := ctx.Err(); err != nil {
		return port.ObjectMeta{}, err
	}
	if err := f.Sync(); err != nil {
		return port.ObjectMeta{}, fmt.Errorf("%w: sync: %v", port.ErrBlobTransient, err)
	}
	if err := f.Close(); err != nil {
		return port.ObjectMeta{}, fmt.Errorf("%w: close: %v", port.ErrBlobTransient, err)
	}

	if opts.CreateOnly {
		err = dir.RenameNoReplace(tmpName, base)
		if errors.Is(err, os.ErrExist) {
			return port.ObjectMeta{}, fmt.Errorf("%w: object %q already exists", port.ErrBlobPrecondition, key)
		}
	} else {
		err = dir.Rename(tmpName, base)
	}
	if err != nil {
		return port.ObjectMeta{}, fmt.Errorf("%w: commit: %v", port.ErrBlobTransient, err)
	}
	cleanup = false
	_, mtime, _, _ := dir.StatEntry(base)
	return port.ObjectMeta{Key: key, Size: n, LastModified: mtime}, nil
}

func (s *Store) GetStream(ctx context.Context, key string) (io.ReadCloser, port.ObjectMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, port.ObjectMeta{}, err
	}
	dirs, base, err := splitKey(key)
	if err != nil {
		return nil, port.ObjectMeta{}, err
	}
	dir, err := s.openParent(dirs, false)
	if err != nil {
		return nil, port.ObjectMeta{}, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
	}
	defer dir.Close()
	f, size, mtime, err := dir.OpenRead(base)
	if err != nil {
		return nil, port.ObjectMeta{}, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
	}
	return f, port.ObjectMeta{Key: key, Size: size, LastModified: mtime}, nil
}

func (s *Store) Head(ctx context.Context, key string) (port.ObjectMeta, bool, error) {
	if err := ctx.Err(); err != nil {
		return port.ObjectMeta{}, false, err
	}
	dirs, base, err := splitKey(key)
	if err != nil {
		return port.ObjectMeta{}, false, err
	}
	dir, err := s.openParent(dirs, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return port.ObjectMeta{}, false, nil
		}
		return port.ObjectMeta{}, false, err
	}
	defer dir.Close()
	size, mtime, isDir, err := dir.StatEntry(base)
	if err != nil {
		if fsx.IsNotExist(err) {
			return port.ObjectMeta{}, false, nil
		}
		return port.ObjectMeta{}, false, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
	}
	if isDir {
		return port.ObjectMeta{}, false, nil
	}
	return port.ObjectMeta{Key: key, Size: size, LastModified: mtime}, true, nil
}

func (s *Store) List(ctx context.Context, prefix string) iter.Seq2[port.ObjectMeta, error] {
	return func(yield func(port.ObjectMeta, error) bool) {
		rootDir, err := fsx.OpenDir(s.root)
		if err != nil {
			yield(port.ObjectMeta{}, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err))
			return
		}
		defer rootDir.Close()
		var walk func(d *fsx.Dir, rel string) bool
		walk = func(d *fsx.Dir, rel string) bool {
			if err := ctx.Err(); err != nil {
				yield(port.ObjectMeta{}, err)
				return false
			}
			names, err := d.Names()
			if err != nil {
				yield(port.ObjectMeta{}, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err))
				return false
			}
			for _, name := range names {
				if strings.HasPrefix(name, partPrefix) {
					continue
				}
				childRel := name
				if rel != "" {
					childRel = rel + "/" + name
				}
				size, mtime, isDir, err := d.StatEntry(name)
				if err != nil {
					yield(port.ObjectMeta{}, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err))
					return false
				}
				if isDir {
					sub, err := d.OpenDir(name)
					if err != nil {
						yield(port.ObjectMeta{}, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err))
						return false
					}
					cont := walk(sub, childRel)
					_ = sub.Close()
					if !cont {
						return false
					}
					continue
				}
				if prefix != "" && !strings.HasPrefix(childRel, prefix) {
					continue
				}
				if !yield(port.ObjectMeta{Key: childRel, Size: size, LastModified: mtime}, nil) {
					return false
				}
			}
			return true
		}
		walk(rootDir, "")
	}
}

func (s *Store) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dirs, base, err := splitKey(key)
	if err != nil {
		return err
	}
	dir, err := s.openParent(dirs, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer dir.Close()
	if err := dir.Remove(base); err != nil {
		return fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
	}
	return nil
}

func (s *Store) ListIncompleteUploads(ctx context.Context, prefix string) ([]port.IncompleteUpload, error) {
	rootDir, err := fsx.OpenDir(s.root)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
	}
	defer rootDir.Close()
	var out []port.IncompleteUpload
	var walk func(d *fsx.Dir, rel string) error
	walk = func(d *fsx.Dir, rel string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		names, err := d.Names()
		if err != nil {
			return err
		}
		for _, name := range names {
			childRel := name
			if rel != "" {
				childRel = rel + "/" + name
			}
			_, mtime, isDir, err := d.StatEntry(name)
			if err != nil {
				return err
			}
			if isDir {
				sub, err := d.OpenDir(name)
				if err != nil {
					return err
				}
				err = walk(sub, childRel)
				_ = sub.Close()
				if err != nil {
					return err
				}
				continue
			}
			if strings.HasPrefix(name, partPrefix) && (prefix == "" || strings.HasPrefix(childRel, prefix)) {
				out = append(out, port.IncompleteUpload{
					Key:         childRel,
					UploadID:    name,
					InitiatedAt: time.Unix(mtime, 0).UTC(),
				})
			}
		}
		return nil
	}
	if err := walk(rootDir, ""); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) AbortUpload(ctx context.Context, u port.IncompleteUpload) error {
	return s.Delete(ctx, u.Key)
}

// Capabilities reports filesystem's atomic RenameNoReplace guarantee.
func (s *Store) Capabilities() port.BlobCapabilities {
	return port.BlobCapabilities{AtomicCreateOnly: true}
}

func (s *Store) Probe(ctx context.Context) (port.ProbeReport, error) {
	probeKey := ".probe/" + s.ids.Token()[:16]
	if _, err := s.PutStream(ctx, probeKey, bytes.NewReader([]byte("probe")), port.PutOptions{CreateOnly: true}); err != nil {
		return port.ProbeReport{Reachable: false, Detail: err.Error()}, err
	}
	defer func() { _ = s.Delete(ctx, probeKey) }()
	_, err := s.PutStream(ctx, probeKey, bytes.NewReader([]byte("probe2")), port.PutOptions{CreateOnly: true})
	condOK := errors.Is(err, port.ErrBlobPrecondition)
	return port.ProbeReport{
		Reachable:                  true,
		ConditionalCreateSupported: condOK,
		FsyncSupported:             true,
		Detail:                     "filesystem target verified",
	}, nil
}
