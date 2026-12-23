package spi

import (
	"context"
	"io"
)

// Cred identifies a process identity for privilege drop.
type Cred struct {
	UID uint32
	GID uint32
}

// Dropped performs file work as another user (re-executed child process).
type Dropped interface {
	ReadKeys(ctx context.Context, cred Cred, home string) (string, bool, error)
	WriteKeys(ctx context.Context, cred Cred, home string, content string) error
	Tar(ctx context.Context, cred Cred, dir string, out io.Writer) error
}

// FileInfo is the lstat result of a path.
type FileInfo struct {
	Mode  uint32 // permission bits incl. setuid/setgid/sticky
	UID   uint32
	GID   uint32
	IsDir bool
	Size  int64
	// Dev, Ino and MtimeNs identify one version of the file: a write or
	// an atomic replace changes them, so a cache keyed by them notices.
	Dev     uint64
	Ino     uint64
	MtimeNs int64
}

// Files is root file access restricted to known locations; every path is
// resolved fd-by-fd without following symlinks.
type Files interface {
	ReadFile(abs string, max int64) ([]byte, FileInfo, error)
	// ReadFileRange reads at most max bytes starting at offset (max must be > 0).
	ReadFileRange(abs string, offset, max int64) ([]byte, FileInfo, error)
	// AppendFile appends to an existing regular file.
	AppendFile(abs string, data []byte) error
	Stat(abs string) (FileInfo, error)
	WriteFile(abs string, data []byte, mode uint32, uid, gid int) error
	CreateExcl(abs string, data []byte, mode uint32, uid, gid int) error
	OpenCreate(abs string, mode uint32, uid, gid int) (io.WriteCloser, error)
	Rename(fromAbs, toAbs string) error // same directory only; the directory is synced after
	SetOwnerMode(abs string, mode uint32, uid, gid int) error
	Remove(abs string) error // a missing path is not an error
	RemoveEmptyDir(abs string) error
	RemoveTree(abs string) error
	EnsureDir(abs string, mode uint32, uid, gid int) error // parent must exist
	Exists(abs string) (bool, error)
	// List returns the entry names of a directory (sorted; a missing
	// directory is empty).
	List(abs string) ([]string, error)
	// Symlink atomically points link at target (never followed).
	Symlink(target, link string) error
	AssertSealedChain(abs string) error
	AssertSealedTree(abs string) error
	// AssertSealedStableLink checks a whitelist symlink then its sealed target.
	AssertSealedStableLink(abs string) error
}

// TarFiles streams and restores deterministic tar archives over fsx with
// strict allowed-root and no-symlink enforcement.
type TarFiles interface {
	StreamTar(ctx context.Context, allowedRoots []string, paths []string, w io.Writer) error
	RestoreTar(ctx context.Context, allowedRoots []string, r io.Reader) error
}
