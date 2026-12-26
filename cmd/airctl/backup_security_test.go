package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/atomicfs"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/bounded"
)

func buildTar(t *testing.T, fn func(*tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	fn(tw)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRestoreTarArchiveRejectsSymlinkHardlinkEscapeAndOversize(t *testing.T) {
	t.Parallel()
	t.Run("reject symlink entry", func(t *testing.T) {
		raw := buildTar(t, func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{
				Name:     "evil-link",
				Typeflag: tar.TypeSymlink,
				Linkname: "/etc/passwd",
				Mode:     0o777,
			})
		})
		if err := restoreTarArchive(bytes.NewReader(raw), t.TempDir(), 1024); err == nil {
			t.Fatal("expected symlink tar entry to be rejected")
		}
	})

	t.Run("reject hardlink entry", func(t *testing.T) {
		raw := buildTar(t, func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{
				Name:     "evil-hard",
				Typeflag: tar.TypeLink,
				Linkname: "/etc/passwd",
				Mode:     0o600,
			})
		})
		if err := restoreTarArchive(bytes.NewReader(raw), t.TempDir(), 1024); err == nil {
			t.Fatal("expected hardlink tar entry to be rejected")
		}
	})

	t.Run("os.Root blocks pre-existing symlink escape", func(t *testing.T) {
		outside := t.TempDir()
		dest := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(dest, "sub")); err != nil {
			t.Fatal(err)
		}
		raw := buildTar(t, func(tw *tar.Writer) {
			body := []byte("pwned")
			_ = tw.WriteHeader(&tar.Header{
				Name:     "sub/escaped.txt",
				Typeflag: tar.TypeReg,
				Mode:     0o600,
				Size:     int64(len(body)),
			})
			_, _ = tw.Write(body)
		})
		if err := restoreTarArchive(bytes.NewReader(raw), dest, 1024); err == nil {
			t.Fatal("expected os.Root to reject write through pre-existing symlink")
		}
		if _, err := os.Stat(filepath.Join(outside, "escaped.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("file escaped outside root: %v", err)
		}
	})

	t.Run("bounded reader rejects oversize entry", func(t *testing.T) {
		raw := buildTar(t, func(tw *tar.Writer) {
			body := bytes.Repeat([]byte("A"), 129)
			_ = tw.WriteHeader(&tar.Header{
				Name:     "big.bin",
				Typeflag: tar.TypeReg,
				Mode:     0o600,
				Size:     int64(len(body)),
			})
			_, _ = tw.Write(body)
		})
		err := restoreTarArchive(bytes.NewReader(raw), t.TempDir(), 128)
		if !errors.Is(err, bounded.ErrLimitExceeded) {
			t.Fatalf("expected bounded.ErrLimitExceeded, got %v", err)
		}
	})
}

func TestRestoreHubRejectsSymlinkAndHardlinkCollision(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ctl.db")
	if err := os.WriteFile(dbPath, []byte("original-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	symKey := filepath.Join(dir, "ctl-master.sym")
	if err := os.Symlink(dbPath, symKey); err != nil {
		t.Fatal(err)
	}
	if err := atomicfs.CheckNoCollision(dbPath, symKey); err == nil {
		t.Fatal("expected symlink collision error between db and master key")
	}
	hardKey := filepath.Join(dir, "ctl-master.hard")
	if err := os.Link(dbPath, hardKey); err != nil {
		t.Fatal(err)
	}
	if err := atomicfs.CheckNoCollision(dbPath, hardKey); err == nil {
		t.Fatal("expected hardlink collision error between db and master key")
	}
}
