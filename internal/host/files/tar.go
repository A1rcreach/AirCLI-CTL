package files

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

var _ spi.TarFiles = (*Root)(nil)

func (r *Root) checkAllowed(allowedRoots []string, abs string) error {
	if !strings.HasPrefix(abs, "/") || path.Clean(abs) != abs || abs == "/" || strings.Contains(abs, "\x00") {
		return &fsx.UnsafeError{Path: abs, Msg: "not a clean non-root absolute path"}
	}
	roots := allowedRoots
	if len(roots) == 0 {
		roots = r.Allowed
	}
	for _, a := range roots {
		if a != "" && validate.Within(a, abs) {
			return nil
		}
	}
	return &fsx.UnsafeError{Path: abs, Msg: "path outside allowed backup roots"}
}

// StreamTar writes a deterministic tar of paths (each strictly within allowedRoots)
// using fsx with O_NOFOLLOW / RESOLVE_NO_SYMLINKS / RESOLVE_BENEATH. Symlinks
// anywhere along the path or inside directories are rejected.
func (r *Root) StreamTar(ctx context.Context, allowedRoots []string, paths []string, w io.Writer) error {
	if len(paths) == 0 {
		return fault.User(fault.Invalid, "err.detail.backup.paths_required", nil, "at least one path is required")
	}
	sorted := append([]string(nil), paths...)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)

	for _, p := range sorted {
		if err := r.checkAllowed(allowedRoots, p); err != nil {
			return err
		}
	}

	tw := tar.NewWriter(w)
	for _, p := range sorted {
		if err := ctx.Err(); err != nil {
			return err
		}
		parent, base, err := fsx.OpenParent(p)
		if err != nil {
			return err
		}
		st, err := parent.Lstat(base)
		if err != nil {
			parent.Close()
			return err
		}
		typ := st.Mode & fsx.TypeMask
		entryPrefix := strings.TrimPrefix(p, "/")
		switch typ {
		case fsx.TypeLink:
			parent.Close()
			return &fsx.UnsafeError{Path: p, Msg: "symlink rejected"}
		case fsx.TypeReg:
			err = streamRegFile(tw, parent, base, entryPrefix, st)
			parent.Close()
			if err != nil {
				return err
			}
		case fsx.TypeDir:
			sub, oerr := parent.OpenDir(base)
			parent.Close()
			if oerr != nil {
				return oerr
			}
			err = streamDirTree(ctx, tw, sub, entryPrefix, p)
			sub.Close()
			if err != nil {
				return err
			}
		default:
			parent.Close()
			return &fsx.UnsafeError{Path: p, Msg: "unsupported file type"}
		}
	}
	return tw.Close()
}

func streamRegFile(tw *tar.Writer, d *fsx.Dir, name, tarName string, st fsx.Stat) error {
	f, fst, err := d.OpenFile(name)
	if err != nil {
		return err
	}
	defer f.Close()
	hdr := &tar.Header{
		Typeflag: tar.TypeReg,
		Name:     tarName,
		Mode:     int64(fst.Mode & 0o7777),
		Size:     fst.Size,
		ModTime:  time.Unix(st.Mtim.Sec, 0).UTC(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.Copy(tw, io.LimitReader(f, fst.Size))
	return err
}

func streamDirTree(ctx context.Context, tw *tar.Writer, d *fsx.Dir, tarPrefix, absPrefix string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeDir,
		Name:     tarPrefix + "/",
		Mode:     0o755,
		ModTime:  time.Unix(0, 0).UTC(),
	}); err != nil {
		return err
	}
	names, err := d.Names()
	if err != nil {
		return err
	}
	slices.Sort(names)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		st, err := d.Lstat(name)
		if err != nil {
			return err
		}
		childTar := tarPrefix + "/" + name
		childAbs := path.Join(absPrefix, name)
		switch st.Mode & fsx.TypeMask {
		case fsx.TypeLink:
			return &fsx.UnsafeError{Path: childAbs, Msg: "symlink rejected"}
		case fsx.TypeReg:
			if err := streamRegFile(tw, d, name, childTar, st); err != nil {
				return err
			}
		case fsx.TypeDir:
			sub, err := d.OpenDir(name)
			if err != nil {
				return err
			}
			err = streamDirTree(ctx, tw, sub, childTar, childAbs)
			sub.Close()
			if err != nil {
				return err
			}
		default:
			return &fsx.UnsafeError{Path: childAbs, Msg: "unsupported file type"}
		}
	}
	return nil
}

// RestoreTar extracts regular files and directories from r strictly within
// allowedRoots using fsx (rejecting symlinks, hardlinks, .., and escapes).
func (r *Root) RestoreTar(ctx context.Context, allowedRoots []string, src io.Reader) error {
	tr := tar.NewReader(src)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fault.User(fault.SafetyCheck, "err.detail.backup.tar_unreadable", nil, "tar stream: %v", err)
		}
		cleanRel := path.Clean(strings.TrimPrefix(hdr.Name, "/"))
		if cleanRel == "." || cleanRel == "" || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || strings.Contains(hdr.Name, "\x00") {
			return &fsx.UnsafeError{Path: hdr.Name, Msg: "invalid tar entry path"}
		}
		abs := "/" + cleanRel
		if err := r.checkAllowed(allowedRoots, abs); err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			parent, base, err := fsx.OpenParent(abs)
			if err != nil {
				return err
			}
			mode := uint32(hdr.Mode & 0o777)
			if mode == 0 {
				mode = 0o755
			}
			sub, _, err := parent.EnsureDir(base, mode, -1, -1)
			parent.Close()
			if err != nil {
				return err
			}
			sub.Close()
		case tar.TypeReg:
			parent, base, err := fsx.OpenParent(abs)
			if err != nil {
				return err
			}
			mode := uint32(hdr.Mode & 0o777)
			if mode == 0 {
				mode = 0o600
			}
			data, rerr := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
			if rerr != nil {
				parent.Close()
				return rerr
			}
			if int64(len(data)) != hdr.Size {
				parent.Close()
				return fmt.Errorf("tar entry %s size mismatch", hdr.Name)
			}
			werr := parent.WriteFile(base, data, mode, -1, -1)
			parent.Close()
			if werr != nil {
				return werr
			}
		case tar.TypeSymlink, tar.TypeLink:
			return &fsx.UnsafeError{Path: hdr.Name, Msg: "symlinks and hardlinks are forbidden in restore tar"}
		default:
			return &fsx.UnsafeError{Path: hdr.Name, Msg: fmt.Sprintf("unsupported tar entry type %q", hdr.Typeflag)}
		}
	}
}
