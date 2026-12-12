package masterkey

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// A record round-trips; another key, a tampered record, a missing or
// short key all fail.
func TestSealAndFailClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	raw := bytes.Repeat([]byte{7}, Size)
	if err := os.WriteFile(filepath.Join(dir, Credential), raw, 0o400); err != nil {
		t.Fatal(err)
	}
	k, err := Load(dir, tokens{})
	if err != nil {
		t.Fatal(err)
	}
	s, err := k.Encrypt(ctx, []byte("seed"))
	if err != nil || bytes.Contains(s, []byte("seed")) {
		t.Fatalf("sealed %x %v", s, err)
	}
	if p, err := k.Unseal(ctx, s); err != nil || string(p) != "seed" {
		t.Fatalf("unseal %q %v", p, err)
	}
	s[len(s)-1] ^= 1
	if _, err := k.Unseal(ctx, s); err == nil {
		t.Fatal("tampered record opened")
	}
	other, _ := New(bytes.Repeat([]byte{8}, Size), tokens{})
	s2, _ := k.Encrypt(ctx, []byte("x"))
	if _, err := other.Unseal(ctx, s2); err == nil {
		t.Fatal("record opened under another key")
	}
	if _, err := Load("", tokens{}); err == nil {
		t.Fatal("no credentials directory accepted")
	}
	if _, err := Load(t.TempDir(), tokens{}); err == nil {
		t.Fatal("missing key accepted")
	}
	if _, err := New(raw[:16], tokens{}); err == nil {
		t.Fatal("short key accepted")
	}
}

// tokens is a test token source (a counter: distinct nonces).
type tokens struct{}

var counter int

func (tokens) New() string { return "" }
func (tokens) Token() string {
	counter++
	return fmt.Sprintf("%064x", counter)
}
