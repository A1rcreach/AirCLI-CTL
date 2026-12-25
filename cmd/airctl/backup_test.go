package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
)

func TestEncryptedBackupAndRestore(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	rootDir := filepath.Join(dir, "aircreach")
	l := layout.Layout{Root: rootDir}
	ctlDB := l.ControlDB()
	hostDB := l.DB()
	masterCred := l.CredFile(api.CTLMasterKeyOwner, api.CTLMasterKey)
	for p, body := range map[string]string{
		ctlDB:      "ctl-sqlite-payload",
		hostDB:     "host-sqlite-payload",
		masterCred: "sealed-master-key",
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	enc := filepath.Join(dir, "backup.enc")
	pass := []byte("correct-horse-battery-staple")
	if err := createEncryptedBackup(enc, pass, l.Root, []string{ctlDB, hostDB, masterCred}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(enc)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("ctl-sqlite-payload")) || bytes.Contains(raw, []byte("sealed-master-key")) {
		t.Fatal("backup contains plaintext")
	}

	dest := filepath.Join(dir, "restored")
	if err := restoreEncryptedBackup(enc, []byte("wrong-passphrase-123"), dest); err == nil {
		t.Fatal("expected decryption failure with wrong passphrase")
	}
	if err := restoreEncryptedBackup(enc, pass, dest); err != nil {
		t.Fatal(err)
	}
	rl := layout.Layout{Root: dest}
	for p, want := range map[string]string{
		rl.ControlDB(): "ctl-sqlite-payload",
		rl.DB():        "host-sqlite-payload",
		rl.CredFile(api.CTLMasterKeyOwner, api.CTLMasterKey): "sealed-master-key",
	} {
		got, err := os.ReadFile(p)
		if err != nil || string(got) != want {
			t.Fatalf("restored %s = %q (err=%v), want %q", p, got, err, want)
		}
	}
}

func TestReadPassphraseValidation(t *testing.T) {
	t.Parallel()
	if _, err := readPassphrase(""); err == nil {
		t.Fatal("expected error when passphrase path is empty")
	}
	dir := t.TempDir()
	shortFile := filepath.Join(dir, "short.pass")
	if err := os.WriteFile(shortFile, []byte("too-short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPassphrase(shortFile); err == nil {
		t.Fatal("expected error for passphrase shorter than 12 bytes")
	}
	validFile := filepath.Join(dir, "valid.pass")
	if err := os.WriteFile(validFile, []byte("  twelve-or-more-bytes \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readPassphrase(validFile)
	if err != nil || string(got) != "twelve-or-more-bytes" {
		t.Fatalf("readPassphrase = %q, err=%v", got, err)
	}
}

func TestRestoreRejectsMalformedHeaderAndUnsafeEntries(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pass := []byte("correct-horse-battery-staple")
	badHeader := filepath.Join(dir, "bad.enc")
	if err := os.WriteFile(badHeader, []byte("NOT-AIRCTL"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restoreEncryptedBackup(badHeader, pass, filepath.Join(dir, "out")); err == nil {
		t.Fatal("expected invalid backup header error")
	}

	for _, unsafeName := range []string{"../escape.db", "/etc/passwd", `a\b.db`, "."} {
		var tarBuf bytes.Buffer
		gz := gzip.NewWriter(&tarBuf)
		tw := tar.NewWriter(gz)
		payload := []byte("x")
		if err := tw.WriteHeader(&tar.Header{Name: unsafeName, Mode: 0o600, Size: int64(len(payload))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}

		salt := bytes.Repeat([]byte{1}, 16)
		key := pbkdf2SHA256(pass, salt, 100000, 32)
		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		nonce := bytes.Repeat([]byte{2}, gcm.NonceSize())
		sealed := gcm.Seal(nil, nonce, tarBuf.Bytes(), []byte(backupMagic))

		var encBuf bytes.Buffer
		encBuf.WriteString(backupMagic)
		encBuf.Write(salt)
		encBuf.Write(nonce)
		encBuf.Write(sealed)

		in := filepath.Join(dir, "unsafe.enc")
		if err := os.WriteFile(in, encBuf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		err = restoreEncryptedBackup(in, pass, filepath.Join(dir, "dest"))
		if err == nil || !strings.Contains(err.Error(), "unsafe backup entry") {
			t.Fatalf("entry %q: got err=%v, want unsafe backup entry", unsafeName, err)
		}
	}
}

func TestRestoreTarArchiveBoundedSecurityAndLimits(t *testing.T) {
	t.Parallel()
	makeTar := func(entries []struct {
		hdr  tar.Header
		body []byte
	}) *bytes.Buffer {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, e := range entries {
			h := e.hdr
			if h.Typeflag == 0 {
				h.Typeflag = tar.TypeReg
			}
			if h.Typeflag == tar.TypeReg {
				h.Size = int64(len(e.body))
			}
			if h.Mode == 0 {
				h.Mode = 0o600
			}
			if err := tw.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
			if h.Typeflag == tar.TypeReg && len(e.body) > 0 {
				if _, err := tw.Write(e.body); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return &buf
	}

	// 1. Valid TypeDir + TypeReg succeeds.
	t.Run("valid dir and files", func(t *testing.T) {
		buf := makeTar([]struct {
			hdr  tar.Header
			body []byte
		}{
			{hdr: tar.Header{Name: "sub/", Typeflag: tar.TypeDir, Mode: 0o700}},
			{hdr: tar.Header{Name: "sub/a.txt", Typeflag: tar.TypeReg}, body: []byte("hello")},
		})
		dest := filepath.Join(t.TempDir(), "out")
		if err := restoreTarArchiveBounded(buf, dest, 1024, 2048, 10); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(dest, "sub", "a.txt"))
		if err != nil || string(got) != "hello" {
			t.Fatalf("read restored file: %q err=%v", string(got), err)
		}
	})

	// 2. Total decompressed bytes limit enforced.
	t.Run("total bytes limit exceeded", func(t *testing.T) {
		buf := makeTar([]struct {
			hdr  tar.Header
			body []byte
		}{
			{hdr: tar.Header{Name: "a.bin"}, body: bytes.Repeat([]byte("a"), 60)},
			{hdr: tar.Header{Name: "b.bin"}, body: bytes.Repeat([]byte("b"), 60)},
		})
		err := restoreTarArchiveBounded(buf, filepath.Join(t.TempDir(), "out"), 100, 100, 10)
		if err == nil || !strings.Contains(err.Error(), "total decompressed bytes") {
			t.Fatalf("expected total bytes limit error, got %v", err)
		}
	})

	// 3. Entry count limit enforced.
	t.Run("entry count limit exceeded", func(t *testing.T) {
		buf := makeTar([]struct {
			hdr  tar.Header
			body []byte
		}{
			{hdr: tar.Header{Name: "1.txt"}, body: []byte("1")},
			{hdr: tar.Header{Name: "2.txt"}, body: []byte("2")},
			{hdr: tar.Header{Name: "3.txt"}, body: []byte("3")},
		})
		err := restoreTarArchiveBounded(buf, filepath.Join(t.TempDir(), "out"), 1024, 4096, 2)
		if err == nil || !strings.Contains(err.Error(), "maximum entry count") {
			t.Fatalf("expected entry count limit error, got %v", err)
		}
	})

	// 4. Duplicate file entry rejected.
	t.Run("duplicate entry rejected", func(t *testing.T) {
		buf := makeTar([]struct {
			hdr  tar.Header
			body []byte
		}{
			{hdr: tar.Header{Name: "dup.txt"}, body: []byte("first")},
			{hdr: tar.Header{Name: "dup.txt"}, body: []byte("second")},
		})
		err := restoreTarArchiveBounded(buf, filepath.Join(t.TempDir(), "out"), 1024, 4096, 10)
		if err == nil || !strings.Contains(err.Error(), "duplicate backup entry") {
			t.Fatalf("expected duplicate entry error, got %v", err)
		}
	})

	// 5. Symlink, hardlink, and path traversal rejected.
	t.Run("symlink hardlink and escape rejected", func(t *testing.T) {
		cases := []tar.Header{
			{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
			{Name: "hlink", Typeflag: tar.TypeLink, Linkname: "a.txt"},
			{Name: "../escape", Typeflag: tar.TypeDir},
		}
		for _, h := range cases {
			buf := makeTar([]struct {
				hdr  tar.Header
				body []byte
			}{{hdr: h}})
			err := restoreTarArchiveBounded(buf, filepath.Join(t.TempDir(), "out"), 1024, 4096, 10)
			if err == nil || !strings.Contains(err.Error(), "unsafe backup entry") {
				t.Fatalf("header %+v: expected unsafe backup entry error, got %v", h, err)
			}
		}
	})
}

func TestRestoreTarArchiveBoundedCleansUpOnFailure(t *testing.T) {
	t.Parallel()
	build := func(second tar.Header) *bytes.Buffer {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		body := []byte("first")
		if err := tw.WriteHeader(&tar.Header{Name: "sub/deep/first.txt", Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(&second); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return &buf
	}
	bad := tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}

	t.Run("dest created by restore is removed", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "out")
		if err := restoreTarArchiveBounded(build(bad), dest, 1024, 4096, 10); err == nil {
			t.Fatal("expected error for symlink entry")
		}
		if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("destDir created by failed restore should be removed, err=%v", err)
		}
	})

	t.Run("pre-existing dest keeps only its own content", func(t *testing.T) {
		dest := t.TempDir()
		if err := os.WriteFile(filepath.Join(dest, "keep.txt"), []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dest, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := restoreTarArchiveBounded(build(bad), dest, 1024, 4096, 10); err == nil {
			t.Fatal("expected error for symlink entry")
		}
		ents, err := os.ReadDir(dest)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		if strings.Join(names, ",") != "keep.txt,sub" {
			t.Fatalf("destDir after failed restore = %v, want [keep.txt sub]", names)
		}
		sub, _ := os.ReadDir(filepath.Join(dest, "sub"))
		if len(sub) != 0 {
			t.Fatalf("pre-existing sub dir should be empty again, got %v", sub)
		}
	})
}
