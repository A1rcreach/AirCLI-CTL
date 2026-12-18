package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestEncryptedBackupAndRestore(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "control.db")
	if err := os.WriteFile(src, []byte("sqlite-payload-demo"), 0o600); err != nil {
		t.Fatal(err)
	}
	enc := filepath.Join(dir, "backup.enc")
	pass := []byte("correct-horse-battery-staple")
	if err := createEncryptedBackup(enc, pass, []string{src}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(enc)
	if bytes.Contains(raw, []byte("sqlite-payload-demo")) {
		t.Fatal("backup contains plaintext")
	}

	dest := filepath.Join(dir, "restored")
	if err := restoreEncryptedBackup(enc, []byte("wrong-passphrase-123"), dest); err == nil {
		t.Fatal("expected decryption failure with wrong passphrase")
	}
	if err := restoreEncryptedBackup(enc, pass, dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "control.db"))
	if err != nil || string(got) != "sqlite-payload-demo" {
		t.Fatalf("restored=%q err=%v", got, err)
	}
}
