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
}

// Files is root file access restricted to known locations; every path is
// resolved fd-by-fd without following symlinks.
type Files interface {
	ReadFile(abs string, max int64) ([]byte, FileInfo, error)
	Stat(abs string) (FileInfo, error)
	WriteFile(abs string, data []byte, mode uint32, uid, gid int) error
	CreateExcl(abs string, data []byte, mode uint32, uid, gid int) error
	OpenCreate(abs string, mode uint32, uid, gid int) (io.WriteCloser, error)
	Rename(fromAbs, toAbs string) error // same directory only; the directory is synced after
	SetOwnerMode(abs string, mode uint32, uid, gid int) error
	Remove(abs string) error
	RemoveEmptyDir(abs string) error
	RemoveTree(abs string) error
	EnsureDir(abs string, mode uint32, uid, gid int) error // parent must exist
	Exists(abs string) (bool, error)
	// List returns the entry names of a directory (sorted; a missing
	// directory is empty).
	List(abs string) ([]string, error)
	// Symlink atomically points link at target (never followed).
	Symlink(target, link string) error
	// Lstat reports one path as it is (a symlink is not followed); it
	// reads anywhere (the gateway program's chain, CheckTrustedProgram).
	Lstat(abs string) (PathEntry, error)
	AssertSealedChain(abs string) error
	AssertSealedTree(abs string) error
}

// PathEntry is one path as lstat sees it (a symlink is not followed).
type PathEntry struct {
	UID     uint32
	Mode    uint32 // permission bits
	Dir     bool
	Regular bool
	Link    string // a symlink's target, "" otherwise
}
