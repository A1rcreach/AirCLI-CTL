package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
)

func TestEncryptedBackupAndRestore(t *testing.T) {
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
		rl.ControlDB():                                       "ctl-sqlite-payload",
		rl.DB():                                              "host-sqlite-payload",
		rl.CredFile(api.CTLMasterKeyOwner, api.CTLMasterKey): "sealed-master-key",
	} {
		got, err := os.ReadFile(p)
		if err != nil || string(got) != want {
			t.Fatalf("restored %s = %q (err=%v), want %q", p, got, err, want)
		}
	}
}

func TestReadPassphraseValidation(t *testing.T) {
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
